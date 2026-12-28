//! Leads from the definitions a matched document uses. Callers often index
//! files cut into sections without linking them, so the graph has no edges to
//! expand, and a match that calls a helper defined elsewhere arrives without
//! it. A name the strongest matches use, which another document declares,
//! links the two the same way in every language `declarations` reads.

use super::{CompileBudget, Root};
use crate::{ContextError, ContextGraph};
use std::collections::BTreeSet;

/// The strongest lexical matches whose names become leads.
const LEAD_ROOTS: usize = 3;
/// Leads taken from one match.
const LEADS_PER_ROOT: usize = 3;
/// A name more documents declare than this points nowhere in particular.
const MAX_DECLARERS: usize = 2;
/// A name more documents use than this is vocabulary, not a call.
const MAX_USERS: usize = 16;
/// Shorter names (`id`, `new`, `get`) are too common to follow.
const MIN_NAME: usize = 4;

impl ContextGraph {
    /// Documents declaring a name one of the strongest `roots` uses but does
    /// not declare itself, rarest names first, scored a quarter of the root
    /// that led to them so a lexical match always outranks them. Names the
    /// query holds are skipped: those documents are matches already.
    pub(super) fn declared_leads<'a>(
        &'a self,
        roots: &[Root<'a>],
        terms: &BTreeSet<String>,
        allowed: impl Fn(&str) -> bool,
        room: usize,
        seen: &mut BTreeSet<&'a str>,
        budget: &mut CompileBudget,
    ) -> Result<Vec<Root<'a>>, ContextError> {
        let mut leads = Vec::new();
        for root in roots.iter().filter(|root| root.depth == 0).take(LEAD_ROOTS) {
            let Some(node) = self.documents.get(root.id) else {
                continue;
            };
            let mut found = Vec::new();
            for name in node.terms.keys() {
                if name.len() < MIN_NAME || terms.contains(name) || node.declarations.contains(name)
                {
                    continue;
                }
                let Some(posting) = self.postings.get(name) else {
                    continue;
                };
                budget.charge(1, 0)?;
                if posting.len() > MAX_USERS {
                    continue;
                }
                let declarers = (posting.keys())
                    .filter(|id| {
                        (self.documents.get(&***id))
                            .is_some_and(|other| other.declarations.contains(name))
                    })
                    .collect::<Vec<_>>();
                if declarers.len() > MAX_DECLARERS {
                    continue;
                }
                for id in declarers {
                    found.push((posting.len(), &**id));
                }
            }
            found.sort();
            let mut taken = 0;
            for (_, id) in found {
                if taken >= LEADS_PER_ROOT || leads.len() >= room {
                    break;
                }
                if id == root.id || !allowed(id) || !seen.insert(id) {
                    continue;
                }
                leads.push(Root {
                    id,
                    score: root.score / 4,
                    depth: 1,
                    semantic: false,
                    declarations: 0,
                });
                taken += 1;
            }
        }
        Ok(leads)
    }
}
