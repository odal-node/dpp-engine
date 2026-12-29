//! Reading a submission back from the registry's dashboard.
//!
//! A registration is a task on the operator's dashboard. The registry opens it when it
//! accepts the submission and answers with its identifier, so a submission is followed by
//! that identifier: the task says how far processing has got and what the business result
//! was ([`TASK_PATH_TEMPLATE`](dpp_registry::TASK_PATH_TEMPLATE)), and its items say what
//! came of each passport
//! ([`TASK_ITEMS_PATH_TEMPLATE`](dpp_registry::TASK_ITEMS_PATH_TEMPLATE)). Only a submission
//! whose task identifier was lost is looked for in the list of tasks.
//!
//! The routes and the shapes are the ones the Commission publishes, as `dpp-registry` types
//! them. A state this node has no name for is reported as unrecognised, never as a verdict.

use dpp_domain::ports::registry_sync::SubmissionReport;
use dpp_registry::{RegistryTask, RegistryTaskItem, SubmissionOutcome, TaskMessage};

/// Which pages of the list to read, and whether reading them covers it all.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct PagePlan {
    /// The page numbers after the first, in the order to read them.
    pub pages: Vec<u32>,
    /// Whether every task in the list is on a page that will be read.
    pub covers_all: bool,
}

/// How the list is ordered, as the first page shows it.
///
/// The list is asked for newest first ([`TASKS_SORT_NEWEST_FIRST`](dpp_registry::TASKS_SORT_NEWEST_FIRST), what
/// the registry's own interface sends), but what was asked for is not what was
/// delivered, so the order is **checked on the data**, not assumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ListOrder {
    /// The first page's tasks run from the latest submission to the earliest, so
    /// a task just submitted is on the front of the list.
    NewestFirst,
    /// The page does not show it: too few tasks to compare, a run that is
    /// ascending, or one that is not monotonic. Nothing is concluded about where a new task is.
    Unknown,
}

/// Read the order off a page of tasks.
///
/// [`ListOrder::NewestFirst`] only when there are at least two tasks, no later one is newer
/// than an earlier one, and at least one is strictly older. A page of equal times, or of
/// one task, says nothing about direction.
pub(super) fn order_of(tasks: &[RegistryTask]) -> ListOrder {
    let pairs = || {
        tasks
            .windows(2)
            .map(|pair| (pair[0].submitted_at, pair[1].submitted_at))
    };
    if pairs().all(|(first, next)| first >= next) && pairs().any(|(first, next)| first > next) {
        ListOrder::NewestFirst
    } else {
        ListOrder::Unknown
    }
}

/// Decide which pages to read after the first, given how long the list is and how
/// it is ordered.
///
/// A list short enough for `cap` pages is read in full, whatever its order. A
/// longer one is read according to what the first page showed:
///
/// - [`ListOrder::NewestFirst`]: from the **front**, `cap` pages deep. A task just
///   submitted is on the first page, so the budget goes where the answer is, and
///   covers the most recent submissions twice as deep as splitting it would.
/// - [`ListOrder::Unknown`]: from **both ends**, interleaved. A task just submitted
///   is at the front of a newest-first list and at the back of an oldest-first
///   one, and reading only the front never finds it in the second kind once the
///   list outgrows the cap.
pub(super) fn plan_pages(
    total_elements: u64,
    page_size: usize,
    cap: u32,
    order: ListOrder,
) -> PagePlan {
    let page_size = u64::try_from(page_size.max(1)).unwrap_or(u64::MAX);
    let total_pages = total_elements.div_ceil(page_size);
    if total_pages <= u64::from(cap) {
        return PagePlan {
            pages: (1..u32::try_from(total_pages).unwrap_or(cap)).collect(),
            covers_all: true,
        };
    }

    if order == ListOrder::NewestFirst {
        return PagePlan {
            pages: (1..cap).collect(),
            covers_all: false,
        };
    }

    let last = u32::try_from(total_pages - 1).unwrap_or(u32::MAX);
    let front = cap.div_ceil(2);
    let back = cap - front;
    let mut pages = Vec::new();
    for i in 0..front.max(back) {
        if i > 0 && i < front {
            pages.push(i);
        }
        if i < back {
            pages.push(last - i);
        }
    }
    PagePlan {
        pages,
        covers_all: false,
    }
}

/// A finished task, with what came of each passport in it.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct FinishedTask {
    /// The task, as the registry answers for it.
    pub task: RegistryTask,
    /// Its items: one for each passport of the submission.
    pub items: Vec<RegistryTaskItem>,
}

impl FinishedTask {
    /// The unique product identifiers the task's items report.
    pub(super) fn unique_product_identifiers(&self) -> impl Iterator<Item = &str> {
        self.items.iter().filter_map(|item| {
            let data = item.specific_task_item_data.as_ref()?;
            data.unique_product_identifier.as_deref()
        })
    }

    /// Whether reading the task again could tell this node nothing new.
    ///
    /// A task that succeeded and names no registration yet is not: the identifier is what
    /// is waited for.
    pub(super) fn is_complete(&self) -> bool {
        match report_for(&self.task, &self.items) {
            SubmissionReport::Registered { .. }
            | SubmissionReport::Refused { .. }
            | SubmissionReport::Failed { .. } => true,
            // Another operator tool can submit many passports at once, which this node
            // never reports on but does read when it looks for one of its own.
            _ => {
                self.task.succeeded() == Some(true)
                    && !self.items.is_empty()
                    && self
                        .items
                        .iter()
                        .all(|item| registration_of(item).is_some())
            }
        }
    }
}

/// What became of a submission of one passport, read off its task.
///
/// `items` is empty for a task the registry has not finished: it has none worth reading.
///
/// `status` is read before the business result. A task that failed technically says
/// `FAILED` as a refused one does, and only its status tells that nothing was ruled on.
pub(super) fn report_for(task: &RegistryTask, items: &[RegistryTaskItem]) -> SubmissionReport {
    match &task.status {
        SubmissionOutcome::Error => SubmissionReport::Failed {
            reason: reason(task, items)
                .unwrap_or_else(|| "the registry failed and gave no reason".to_owned()),
        },
        SubmissionOutcome::Pending | SubmissionOutcome::Processing => SubmissionReport::Processing,
        status if !status.is_terminal() => SubmissionReport::Unrecognised {
            state: status.wire_str().to_owned(),
        },
        status => match task.succeeded() {
            Some(true) => registered(items),
            Some(false) => SubmissionReport::Refused {
                reason: reason(task, items).unwrap_or_else(|| {
                    "the registry refused the submission and named no error for this passport"
                        .to_owned()
                }),
            },
            None => {
                let result = task
                    .outcome
                    .as_ref()
                    .and_then(|o| o.outcome_result.as_ref());
                SubmissionReport::Unrecognised {
                    state: match result {
                        Some(other) => other.wire_str().to_owned(),
                        None => format!("{}, with no result", status.wire_str()),
                    },
                }
            }
        },
    }
}

/// The registration a successful submission of one passport produced.
fn registered(items: &[RegistryTaskItem]) -> SubmissionReport {
    match items {
        [only] => match registration_of(only) {
            Some(id) => SubmissionReport::Registered {
                registration_id: id.to_owned(),
            },
            None => SubmissionReport::Unrecognised {
                state: "SUCCEEDED, with no registration identifier for the passport".to_owned(),
            },
        },
        _ => SubmissionReport::Unrecognised {
            state: format!(
                "SUCCEEDED, with {} items for a submission of one",
                items.len()
            ),
        },
    }
}

/// The registration identifier an item carries, unless it is blank.
fn registration_of(item: &RegistryTaskItem) -> Option<&str> {
    let data = item.specific_task_item_data.as_ref()?;
    let id = data.unique_registration_identifier.as_deref()?.trim();
    (!id.is_empty()).then_some(id)
}

/// Why a task did not succeed, in the registry's words: what it says of the passports, or
/// of the task where it says nothing of them.
fn reason(task: &RegistryTask, items: &[RegistryTaskItem]) -> Option<String> {
    let details: Vec<String> = items
        .iter()
        .flat_map(|item| item.outcome_details.iter())
        .filter_map(message_text)
        .collect();
    if !details.is_empty() {
        return Some(details.join("; "));
    }
    message_text(task.outcome.as_ref()?.outcome_message.as_ref()?)
}

/// One message with its code, whichever of the two there is.
fn message_text(message: &TaskMessage) -> Option<String> {
    let stated = |text: &Option<String>| {
        let text = text.as_deref().map(str::trim)?;
        (!text.is_empty()).then(|| text.to_owned())
    };
    match (stated(&message.message), stated(&message.code)) {
        (Some(text), Some(code)) => Some(format!("{text} [{code}]")),
        (text, code) => text.or(code),
    }
}

#[cfg(test)]
mod tests {
    use dpp_registry::TaskType;
    use serde_json::json;

    use super::*;

    fn page(times: &[&str]) -> Vec<RegistryTask> {
        times
            .iter()
            .map(|submitted_at| {
                serde_json::from_value(json!({
                    "taskId": "task",
                    "taskType": TaskType::DppRegistration,
                    "status": SubmissionOutcome::Processing,
                    "submittedAt": submitted_at,
                }))
                .unwrap()
            })
            .collect()
    }

    /// At 50 tasks a page and 20 pages, the first of which is already read.
    fn plan(total: u64, order: ListOrder) -> PagePlan {
        plan_pages(total, 50, 20, order)
    }

    #[test]
    fn a_list_that_fits_the_cap_is_read_in_full() {
        let all = |pages: Vec<u32>| PagePlan {
            pages,
            covers_all: true,
        };
        assert_eq!(plan(120, ListOrder::Unknown), all(vec![1, 2]));
        for total in [0, 1, 50] {
            assert_eq!(
                plan(total, ListOrder::Unknown),
                all(vec![]),
                "{total} tasks"
            );
        }
        // Exactly the cap is still covered, and one task more is not, in either order.
        for order in [ListOrder::Unknown, ListOrder::NewestFirst] {
            assert!(plan(1_000, order).covers_all, "{order:?}");
            assert!(!plan(1_001, order).covers_all, "{order:?}");
        }
    }

    /// A task just submitted is at the front of a list that starts with the newest, and at
    /// the back of one that starts with the oldest.
    #[test]
    fn a_long_list_is_read_from_both_ends_unless_it_starts_with_the_newest() {
        let both = plan(5_000, ListOrder::Unknown);
        assert!(!both.covers_all);
        assert_eq!(both.pages[..3], [99, 1, 98]);
        let mut pages = both.pages;
        pages.sort_unstable();
        assert_eq!(pages, (1..10).chain(90..100).collect::<Vec<_>>());

        let front = plan(5_000, ListOrder::NewestFirst);
        assert!(!front.covers_all);
        assert_eq!(front.pages, (1..20).collect::<Vec<_>>());
    }

    /// The order is taken from what the page shows, never from having asked for it.
    #[test]
    fn only_a_page_that_runs_from_latest_to_earliest_is_newest_first() {
        let newest_first: [&[&str]; 2] = [
            &[
                "2026-10-20T12:00:00Z",
                "2026-10-20T11:00:00Z",
                "2026-10-19T09:30:00Z",
            ],
            // Times, not text: 11:00 at +02:00 is earlier than 12:00 UTC.
            &["2026-10-20T12:00:00Z", "2026-10-20T11:00:00+02:00"],
        ];
        for times in newest_first {
            assert_eq!(order_of(&page(times)), ListOrder::NewestFirst, "{times:?}");
        }
        let unknown: [&[&str]; 5] = [
            &["2026-10-19T09:00:00Z", "2026-10-20T09:00:00Z"],
            &[
                "2026-10-20T09:00:00Z",
                "2026-10-19T09:00:00Z",
                "2026-10-21T09:00:00Z",
            ],
            &["2026-10-20T09:00:00Z", "2026-10-20T09:00:00Z"],
            &["2026-10-20T09:00:00Z"],
            &[],
        ];
        for times in unknown {
            assert_eq!(order_of(&page(times)), ListOrder::Unknown, "{times:?}");
        }
    }
}
