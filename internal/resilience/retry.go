package resilience

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Budget caps retries so failures cannot amplify into a retry storm. Each
// successful call deposits tokens; each retry consumes one.
type Budget struct {
	mu      sync.Mutex
	tokens  float64
	max     float64
	deposit float64
}

// NewBudget creates a budget holding max tokens, refilled by deposit per
// successful operation.
func NewBudget(max float64, deposit float64) *Budget {
	if max <= 0 {
		max = 10
	}
	if deposit <= 0 {
		deposit = 1
	}
	return &Budget{tokens: max, max: max, deposit: deposit}
}

// Allow consumes one retry token.
func (b *Budget) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Deposit records a success, refilling the budget.
func (b *Budget) Deposit() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens += b.deposit
	if b.tokens > b.max {
		b.tokens = b.max
	}
}

// Tokens returns the current token count.
func (b *Budget) Tokens() float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tokens
}

// Classifier decides whether an error may be retried and how long to wait.
type Classifier func(err error) (retryable bool, retryAfter time.Duration)

// RetryPolicy retries only operations the caller declares safe (read-only or
// provider-idempotent). It never converts an exhausted retry into a
// confirmed failure: the last error is returned unchanged.
type RetryPolicy struct {
	MaxAttempts int
	MaxDelay    time.Duration
	MaxTotal    time.Duration
	Backoff     Backoff
	Budget      *Budget
	Classify    Classifier
	// Sleep is injectable for tests.
	Sleep func(ctx context.Context, d time.Duration) error
	// Metrics records retry attempts and exhausted budgets.
	Metrics *Metrics
	// Operation labels metrics.
	Operation string
}

// ErrRetryBudgetExhausted is returned as a wrapper when the budget denies a
// retry; the last error is still unwrappable.
var ErrRetryBudgetExhausted = errors.New("resilience: retry budget exhausted")

// Do runs fn with the policy.
func (p RetryPolicy) Do(ctx context.Context, fn func(context.Context) error) error {
	attempts := p.MaxAttempts
	if attempts <= 0 {
		attempts = 3
	}
	sleep := p.Sleep
	if sleep == nil {
		sleep = Sleep
	}
	start := time.Now()
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if attempt > 0 {
			if p.Metrics != nil {
				p.Metrics.RecordRetry(p.Operation)
			}
		}
		lastErr = fn(ctx)
		if lastErr == nil {
			if p.Budget != nil {
				p.Budget.Deposit()
			}
			return nil
		}
		retryable, retryAfter := false, time.Duration(0)
		if p.Classify != nil {
			retryable, retryAfter = p.Classify(lastErr)
		}
		if !retryable || attempt == attempts-1 {
			return lastErr
		}
		if p.Budget != nil && !p.Budget.Allow() {
			if p.Metrics != nil {
				p.Metrics.RecordBudgetExhausted(p.Operation)
			}
			return errors.Join(ErrRetryBudgetExhausted, lastErr)
		}
		delay := p.Backoff.Duration(attempt)
		if retryAfter > 0 {
			delay = retryAfter
		}
		if p.MaxDelay > 0 && delay > p.MaxDelay {
			delay = p.MaxDelay
		}
		if p.MaxTotal > 0 && time.Since(start)+delay > p.MaxTotal {
			return lastErr
		}
		if err := sleep(ctx, delay); err != nil {
			return err
		}
	}
	return lastErr
}
