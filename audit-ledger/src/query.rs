//! Compliance query interface for the audit ledger.
//!
//! Provides structured queries for compliance reporting, forensic analysis,
//! and real-time monitoring of the SIGIL mesh.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::ledger::{AuditEntry, AuditEventType, AuditLedger, LedgerError};

/// A structured audit query.
#[derive(Debug, Clone)]
pub struct AuditQuery {
    /// Filter by event types
    pub event_types: Option<Vec<AuditEventType>>,
    /// Filter by actor SPIFFE ID (exact match)
    pub actor: Option<String>,
    /// Filter by subject SPIFFE ID (exact match)
    pub subject: Option<String>,
    /// Filter by task ID
    pub task_id: Option<String>,
    /// Filter by token hash
    pub token_hash: Option<String>,
    /// Filter by chain ID
    pub chain_id: Option<String>,
    /// Start of time range
    pub from: Option<DateTime<Utc>>,
    /// End of time range
    pub to: Option<DateTime<Utc>>,
    /// Maximum number of results
    pub limit: Option<usize>,
    /// Offset for pagination
    pub offset: Option<usize>,
}

impl AuditQuery {
    /// Create a new empty query (matches everything).
    pub fn new() -> Self {
        Self {
            event_types: None,
            actor: None,
            subject: None,
            task_id: None,
            token_hash: None,
            chain_id: None,
            from: None,
            to: None,
            limit: None,
            offset: None,
        }
    }

    pub fn event_types(mut self, types: Vec<AuditEventType>) -> Self {
        self.event_types = Some(types);
        self
    }

    pub fn actor(mut self, actor: &str) -> Self {
        self.actor = Some(actor.to_string());
        self
    }

    pub fn subject(mut self, subject: &str) -> Self {
        self.subject = Some(subject.to_string());
        self
    }

    pub fn task_id(mut self, task_id: &str) -> Self {
        self.task_id = Some(task_id.to_string());
        self
    }

    pub fn token_hash(mut self, hash: &str) -> Self {
        self.token_hash = Some(hash.to_string());
        self
    }

    pub fn chain_id(mut self, chain_id: &str) -> Self {
        self.chain_id = Some(chain_id.to_string());
        self
    }

    pub fn time_range(mut self, from: DateTime<Utc>, to: DateTime<Utc>) -> Self {
        self.from = Some(from);
        self.to = Some(to);
        self
    }

    pub fn last_hours(mut self, hours: i64) -> Self {
        self.from = Some(Utc::now() - Duration::hours(hours));
        self.to = Some(Utc::now());
        self
    }

    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    pub fn offset(mut self, offset: usize) -> Self {
        self.offset = Some(offset);
        self
    }

    /// Execute this query against a ledger.
    pub fn execute(&self, ledger: &AuditLedger) -> Result<AuditQueryResult, LedgerError> {
        let all_entries = ledger.all_entries()?;
        let total_entries = all_entries.len();

        let filtered: Vec<AuditEntry> = all_entries
            .into_iter()
            .filter(|entry| self.matches(entry))
            .collect();

        let total_matches = filtered.len();

        // Apply offset and limit
        let offset = self.offset.unwrap_or(0);
        let limit = self.limit.unwrap_or(usize::MAX);

        let results: Vec<AuditEntry> = filtered
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect();

        Ok(AuditQueryResult {
            entries: results,
            total_matches,
            total_entries,
            offset,
            has_more: offset + limit < total_matches,
        })
    }

    /// Check if an entry matches all filters in this query.
    fn matches(&self, entry: &AuditEntry) -> bool {
        // Event type filter
        if let Some(ref types) = self.event_types {
            if !types.contains(&entry.event_type) {
                return false;
            }
        }

        // Actor filter
        if let Some(ref actor) = self.actor {
            if entry.actor != *actor {
                return false;
            }
        }

        // Subject filter
        if let Some(ref subject) = self.subject {
            if entry.subject.as_deref() != Some(subject.as_str()) {
                return false;
            }
        }

        // Task ID filter
        if let Some(ref task_id) = self.task_id {
            if entry.task_id.as_deref() != Some(task_id.as_str()) {
                return false;
            }
        }

        // Token hash filter
        if let Some(ref token_hash) = self.token_hash {
            if entry.token_hash.as_deref() != Some(token_hash.as_str()) {
                return false;
            }
        }

        // Chain ID filter
        if let Some(ref chain_id) = self.chain_id {
            if entry.chain_id.as_deref() != Some(chain_id.as_str()) {
                return false;
            }
        }

        // Time range filter
        if let Some(ref from) = self.from {
            if entry.timestamp < *from {
                return false;
            }
        }
        if let Some(ref to) = self.to {
            if entry.timestamp > *to {
                return false;
            }
        }

        true
    }
}

impl Default for AuditQuery {
    fn default() -> Self {
        Self::new()
    }
}

/// Result of an audit query.
#[derive(Debug, Clone)]
pub struct AuditQueryResult {
    /// The matching entries
    pub entries: Vec<AuditEntry>,
    /// Total number of matches (before pagination)
    pub total_matches: usize,
    /// Total entries in the ledger
    pub total_entries: usize,
    /// Current offset
    pub offset: usize,
    /// Whether there are more results
    pub has_more: bool,
}

/// Generate a compliance report from the ledger.
#[derive(Debug, Serialize, Deserialize)]
pub struct ComplianceReport {
    /// Report generation timestamp
    pub generated_at: DateTime<Utc>,
    /// Time period covered
    pub period_start: DateTime<Utc>,
    pub period_end: DateTime<Utc>,
    /// Total events in the period
    pub total_events: usize,
    /// Breakdown by event type
    pub event_counts: Vec<EventCount>,
    /// Number of unique agents active
    pub unique_agents: usize,
    /// Number of unique tasks
    pub unique_tasks: usize,
    /// Number of token revocations
    pub revocations: usize,
    /// Number of denied tool invocations
    pub denials: usize,
    /// Number of scope escalation attempts (denied delegations)
    pub escalation_attempts: usize,
    /// Merkle root at report time
    pub merkle_root: String,
    /// Overall compliance status
    pub compliant: bool,
    /// Any compliance warnings
    pub warnings: Vec<String>,
}

/// Count of events by type.
#[derive(Debug, Serialize, Deserialize)]
pub struct EventCount {
    pub event_type: String,
    pub count: usize,
}

/// Generate a compliance report for a given time period.
pub fn generate_compliance_report(
    ledger: &AuditLedger,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Result<ComplianceReport, LedgerError> {
    let entries = ledger.get_by_time_range(from, to)?;
    let total_events = entries.len();

    // Count by event type
    let mut type_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut unique_agents: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut unique_tasks: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut revocations = 0;
    let mut denials = 0;

    for entry in &entries {
        *type_counts.entry(entry.event_type.to_string()).or_insert(0) += 1;
        unique_agents.insert(entry.actor.clone());
        if let Some(ref task) = entry.task_id {
            unique_tasks.insert(task.clone());
        }
        if entry.event_type == AuditEventType::TokenRevoked {
            revocations += 1;
        }
        if entry.event_type == AuditEventType::ToolDenied {
            denials += 1;
        }
    }

    let event_counts: Vec<EventCount> = type_counts
        .into_iter()
        .map(|(event_type, count)| EventCount { event_type, count })
        .collect();

    let merkle_root = ledger.merkle_root()?.unwrap_or_default();

    let mut warnings = Vec::new();
    if denials > 0 {
        warnings.push(format!("{} tool invocation(s) were denied", denials));
    }
    if revocations > total_events / 10 && total_events > 10 {
        warnings.push(format!(
            "high revocation rate: {} out of {} events",
            revocations, total_events
        ));
    }

    Ok(ComplianceReport {
        generated_at: Utc::now(),
        period_start: from,
        period_end: to,
        total_events,
        event_counts,
        unique_agents: unique_agents.len(),
        unique_tasks: unique_tasks.len(),
        revocations,
        denials,
        escalation_attempts: 0,
        merkle_root,
        compliant: warnings.is_empty(),
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::AuditEvent;

    fn populated_ledger() -> AuditLedger {
        let ledger = AuditLedger::new();

        ledger.record(AuditEvent::token_issued("issuer", "agent-1", "task-A", "h1")).unwrap();
        ledger.record(AuditEvent::token_issued("issuer", "agent-2", "task-A", "h2")).unwrap();
        ledger.record(AuditEvent::token_validated("validator", "h1")).unwrap();
        ledger.record(AuditEvent::token_revoked("issuer", "h1")).unwrap();
        ledger.record(AuditEvent::tool_authorized("agent-1", "code.read", "h2")).unwrap();
        ledger.record(AuditEvent::tool_denied("agent-2", "admin.delete", "not in scope")).unwrap();
        ledger.record(AuditEvent::token_issued("issuer", "agent-3", "task-B", "h3")).unwrap();

        ledger
    }

    #[test]
    fn test_query_all() {
        let ledger = populated_ledger();
        let result = AuditQuery::new().execute(&ledger).unwrap();
        assert_eq!(result.total_matches, 7);
    }

    #[test]
    fn test_query_by_event_type() {
        let ledger = populated_ledger();
        let result = AuditQuery::new()
            .event_types(vec![AuditEventType::TokenIssued])
            .execute(&ledger)
            .unwrap();
        assert_eq!(result.total_matches, 3);
    }

    #[test]
    fn test_query_by_actor() {
        let ledger = populated_ledger();
        let result = AuditQuery::new()
            .actor("issuer")
            .execute(&ledger)
            .unwrap();
        assert_eq!(result.total_matches, 4); // 3 issued + 1 revoked
    }

    #[test]
    fn test_query_by_task() {
        let ledger = populated_ledger();
        let result = AuditQuery::new()
            .task_id("task-A")
            .execute(&ledger)
            .unwrap();
        assert_eq!(result.total_matches, 2);
    }

    #[test]
    fn test_query_pagination() {
        let ledger = populated_ledger();
        let result = AuditQuery::new()
            .limit(3)
            .offset(0)
            .execute(&ledger)
            .unwrap();

        assert_eq!(result.entries.len(), 3);
        assert_eq!(result.total_matches, 7);
        assert!(result.has_more);

        let result2 = AuditQuery::new()
            .limit(3)
            .offset(3)
            .execute(&ledger)
            .unwrap();

        assert_eq!(result2.entries.len(), 3);
        assert!(result2.has_more);
    }

    #[test]
    fn test_compliance_report() {
        let ledger = populated_ledger();
        let from = Utc::now() - Duration::hours(1);
        let to = Utc::now() + Duration::seconds(10);

        let report = generate_compliance_report(&ledger, from, to).unwrap();

        assert_eq!(report.total_events, 7);
        assert_eq!(report.revocations, 1);
        assert_eq!(report.denials, 1);
        assert!(!report.compliant); // Has denials
        assert!(!report.warnings.is_empty());
    }
}
