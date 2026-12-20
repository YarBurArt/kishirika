package intel

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"time"
)

const maxRetries = 3

// get fetches url through gate, retrying retryStatuses (e.g. 429) up to three
// times with Retry-After or exponential backoff. The body is capped.
func (c *Client) get(ctx context.Context, gate *Gate, url string, headers map[string]string, retryStatuses []int) ([]byte, error) {
	return c.do(ctx, gate, http.MethodGet, url, nil, headers, retryStatuses, c.RequestLimit)
}

// post sends a JSON body with the same retry policy as get; limit caps the
// response size (OSV pages for old kernels run to tens of megabytes).
func (c *Client) post(ctx context.Context, gate *Gate, url string, body []byte, headers map[string]string, retryStatuses []int, limit int64) ([]byte, error) {
	return c.do(ctx, gate, http.MethodPost, url, body, headers, retryStatuses, limit)
}

func (c *Client) do(ctx context.Context, gate *Gate, method, url string, body []byte, headers map[string]string, retryStatuses []int, limit int64) ([]byte, error) {
	c.ensure()
	if limit <= 0 {
		limit = c.RequestLimit
	}
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := gate.Wait(ctx); err != nil {
			return nil, err
		}
		var reqBody io.Reader
		if body != nil {
			reqBody = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, url, reqBody)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := c.HTTP.Do(req) //nolint:bodyclose // closed below on every path
		if err != nil {
			lastErr = err
			if attempt == maxRetries || ctx.Err() != nil {
				return nil, err
			}
			if serr := gate.sleepFn()(ctx, backoff(attempt, "", gate)); serr != nil {
				return nil, serr
			}
			continue
		}
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		retryAfter := resp.Header.Get("Retry-After")
		status := resp.StatusCode
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if len(respBody) > int(limit) {
			return nil, fmt.Errorf("%s %s: body larger than %d bytes", method, url, limit)
		}
		if status == http.StatusOK {
			return respBody, nil
		}
		lastErr = fmt.Errorf("%s %s: %s", method, url, resp.Status)
		if !contains(retryStatuses, status) || attempt == maxRetries {
			return nil, lastErr
		}
		if serr := gate.sleepFn()(ctx, backoff(attempt, retryAfter, gate)); serr != nil {
			return nil, serr
		}
	}
	return nil, lastErr
}

func backoff(attempt int, retryAfter string, gate *Gate) time.Duration {
	delay := time.Duration(0)
	if retryAfter != "" {
		if seconds, err := strconv.ParseFloat(retryAfter, 64); err == nil && seconds >= 0 {
			delay = time.Duration(seconds * float64(time.Second))
		}
	}
	base := gate.Interval
	if base <= 0 {
		base = time.Second
	}
	exp := base * time.Duration(1<<attempt)
	if exp > delay {
		delay = exp
	}
	delay += time.Duration(rand.Int64N(int64(time.Second))) //nolint:gosec // jitter only
	if delay > 30*time.Second {
		delay = 30 * time.Second
	}
	return delay
}

func contains(values []int, want int) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
