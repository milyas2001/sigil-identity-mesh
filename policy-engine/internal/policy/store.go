// Package policy provides the policy persistence store.
package policy

import (
	"sync"
	"time"

	"go.uber.org/zap"
)

// PolicyRecord represents a stored policy.
type PolicyRecord struct {
	Name          string    `json:"name"`
	Source        string    `json:"source"`
	Description   string    `json:"description"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	Active        bool      `json:"active"`
	Version       int       `json:"version"`
	GeneratedFrom string    `json:"generated_from,omitempty"`
}

// Store provides in-memory policy persistence.
// In production, this would be backed by a database.
type Store struct {
	mu       sync.RWMutex
	policies map[string]PolicyRecord
	logger   *zap.SugaredLogger
}

// NewStore creates a new policy store.
func NewStore(logger *zap.SugaredLogger) *Store {
	return &Store{
		policies: make(map[string]PolicyRecord),
		logger:   logger,
	}
}

// Save persists a policy record.
func (s *Store) Save(record PolicyRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if existing, ok := s.policies[record.Name]; ok {
		record.Version = existing.Version + 1
		record.CreatedAt = existing.CreatedAt
	}

	record.UpdatedAt = time.Now()
	s.policies[record.Name] = record

	s.logger.Debugw("policy saved", "name", record.Name, "version", record.Version)
}

// Get retrieves a policy record by name.
func (s *Store) Get(name string) (PolicyRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	record, ok := s.policies[name]
	return record, ok
}

// Delete removes a policy record.
func (s *Store) Delete(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.policies, name)
	s.logger.Debugw("policy deleted from store", "name", name)
}

// List returns all policy records.
func (s *Store) List() []PolicyRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()

	records := make([]PolicyRecord, 0, len(s.policies))
	for _, r := range s.policies {
		records = append(records, r)
	}
	return records
}

// Count returns the number of stored policies.
func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.policies)
}
