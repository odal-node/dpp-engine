//! A person at the console: the menu the bare `odal` opens, in a pseudo-terminal, with
//! keys sent to it and its screen read back.
//!
//! The menu opens only on a terminal, so nothing less than one shows what a person
//! meets. Every key is sent only once the question it answers is on the screen: between
//! two questions the terminal is not in the state either of them reads keys in.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{Winsize, tcsetwinsize};

use super::Odal;

const ESC: char = '\x1b';

/// How long a question may take to appear. The slowest thing before one is a request
/// to the node.
const PATIENCE: Duration = Duration::from_secs(15);

pub struct Console {
    child: Child,
    keys: File,
    /// Everything printed so far, without the codes that colour it and with a line end
    /// where the cursor was moved.
    screen: Arc<Mutex<String>>,
    /// How much of it the person has read.
    read: usize,
}

impl Console {
    pub fn open(odal: &Odal) -> Console {
        let person = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("a pseudo-terminal");
        grantpt(&person).expect("grant it");
        unlockpt(&person).expect("unlock it");
        // Wide enough that no line of the menu wraps.
        let size = Winsize {
            ws_row: 60,
            ws_col: 200,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        tcsetwinsize(&person, size).expect("give it a size");
        let name = ptsname(&person, Vec::new()).expect("its name");
        let end = || {
            let file = File::options()
                .read(true)
                .write(true)
                .open(OsStr::from_bytes(name.to_bytes()))
                .expect("open the terminal");
            Stdio::from(file)
        };
        let child = odal
            .command(&[])
            .env("TERM", "xterm-256color")
            .stdin(end())
            .stdout(end())
            .stderr(end())
            .spawn()
            .expect("start the console");

        let keys = File::from(person);
        let mut output = keys.try_clone().expect("read the terminal");
        let screen = Arc::new(Mutex::new(String::new()));
        let shown = screen.clone();
        std::thread::spawn(move || {
            let (mut bytes, mut unread) = ([0; 4096], Vec::new());
            // Ends with an error once the console has closed its side.
            while let Ok(n @ 1..) = output.read(&mut bytes) {
                unread.extend_from_slice(&bytes[..n]);
                let whole = whole_part(&unread);
                let text = String::from_utf8_lossy(&unread[..whole]);
                shown.lock().unwrap().push_str(&plain(&text));
                unread.drain(..whole);
            }
        });
        Console {
            child,
            keys,
            screen,
            read: 0,
        }
    }

    /// Answer a list by typing `label`, which filters it, and taking what is left.
    pub fn pick(&mut self, question: &str, label: &str) {
        self.asked(question);
        self.send(&format!("{label}\r"));
        self.answered(question);
    }

    /// Answer a question with `text`, in place of what stands there.
    pub fn answer(&mut self, question: &str, text: &str) {
        self.asked(question);
        // The terminal has no key that clears a line for every program, so what stands
        // there is rubbed out.
        self.send(&"\x7f".repeat(120));
        self.send(&format!("{text}\r"));
        self.answered(question);
    }

    /// Answer with a text the console does not take, and read why. The question stays.
    pub fn refused(&mut self, question: &str, text: &str, why: &str) {
        self.asked(question);
        self.send(&format!("{text}\r"));
        self.said(why);
    }

    /// Take what stands there, and return the line that says what it was.
    pub fn enter(&mut self, question: &str) -> String {
        self.asked(question);
        self.send("\r");
        self.answered(question)
    }

    pub fn yes(&mut self, question: &str) {
        self.asked(question);
        self.send("y\r");
        self.answered(question);
    }

    pub fn no(&mut self, question: &str) {
        self.asked(question);
        self.send("n\r");
        self.answered(question);
    }

    /// Leave a question with Esc.
    pub fn leave(&mut self, question: &str) {
        self.asked(question);
        self.send("\x1b");
        self.wait("<canceled>", |line| line.contains("<canceled>"));
    }

    /// Wait until `text` is on the screen, after everything read so far, and return its
    /// line.
    pub fn said(&mut self, text: &str) -> String {
        self.wait(text, |line| line.contains(text))
    }

    /// Wait for the console to end, which it does well.
    pub fn close(mut self) {
        let start = Instant::now();
        while start.elapsed() < PATIENCE {
            if let Some(status) = self.child.try_wait().expect("the console") {
                assert!(status.success(), "{status}\n{}", self.last_lines());
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the console did not end\n{}", self.last_lines());
    }

    /// The commands the console named while it worked, as `odal --help` spells them.
    pub fn commands(&self, every: &[String]) -> BTreeSet<String> {
        let screen = self.screen.lock().unwrap();
        screen
            .lines()
            .filter_map(|line| Some(line.split_once("≡ odal ")?.1))
            .filter_map(|named| {
                every
                    .iter()
                    .filter(|command| {
                        named
                            .strip_prefix(command.as_str())
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
                    })
                    .max_by_key(|command| command.len())
                    .cloned()
            })
            .collect()
    }

    fn asked(&mut self, question: &str) {
        self.wait(question, |line| {
            line.trim_start().starts_with("? ") && line.contains(question)
        });
    }

    /// The console repeats an answered question with another sign in front.
    fn answered(&mut self, question: &str) -> String {
        self.wait(question, |line| {
            line.trim_start().starts_with("> ") && line.contains(question)
        })
    }

    fn wait(&mut self, what: &str, is_it: impl Fn(&str) -> bool) -> String {
        let start = Instant::now();
        loop {
            {
                let screen = self.screen.lock().unwrap();
                let mut at = self.read;
                // Only whole lines: the rest of the last one may be on its way.
                for line in screen[self.read..].split_inclusive('\n') {
                    at += line.len();
                    if line.ends_with('\n') && is_it(line) {
                        let line = line.trim().to_owned();
                        drop(screen);
                        self.read = at;
                        return line;
                    }
                }
            }
            assert!(
                start.elapsed() < PATIENCE,
                "{what:?} never came. The last lines were:\n{}",
                self.last_lines()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn send(&mut self, keys: &str) {
        self.keys.write_all(keys.as_bytes()).expect("type");
    }

    fn last_lines(&self) -> String {
        let screen = self.screen.lock().unwrap();
        let lines: Vec<&str> = screen.lines().filter(|l| !l.trim().is_empty()).collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// How much of `raw` ends neither inside a character nor inside a control sequence.
fn whole_part(raw: &[u8]) -> usize {
    let characters = match std::str::from_utf8(raw) {
        Err(e) if e.error_len().is_none() => e.valid_up_to(),
        _ => raw.len(),
    };
    match raw[..characters].iter().rposition(|b| *b == ESC as u8) {
        Some(at) if !raw[at..characters].iter().any(u8::is_ascii_alphabetic) => at,
        _ => characters,
    }
}

/// `raw` without its control sequences. One that moves the cursor or clears a line ends
/// the line it is in, so a question drawn again starts a line of its own.
fn plain(raw: &str) -> String {
    let mut text = String::with_capacity(raw.len());
    let mut rest = raw.chars().peekable();
    while let Some(c) = rest.next() {
        match c {
            ESC if rest.peek() == Some(&'[') => {
                rest.next();
                let end = rest.find(|c| c.is_ascii_alphabetic());
                if end.is_some_and(|end| !matches!(end, 'm' | 'h' | 'l')) {
                    text.push('\n');
                }
            }
            '\r' => {}
            c => text.push(c),
        }
    }
    text
}
