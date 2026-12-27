package outcome

import (
	"fmt"
	"go/constant"
	"math"

	"golang.org/x/tools/go/ssa"

	"github.com/ryanfowler/gotcha/internal/engine"
)

// This file knows which status a server can send. A usual server sends a status from 200 to 999. But a client of net/http also gives its
// caller each other status with three digits:
//
//	resp, err := http.Get(url)
//	if err != nil {
//		return err
//	}
//	if resp.StatusCode >= 200 {
//		return resp.Body.Close()
//	}
//	return errStatus // a server that sends the status 099 gets here
//
// The run exists, thus the leak has a proof. The finding must tell which status the run needs; see Found.Status. Only a walk with
// Way.Response can tell it, and it also knows that a response with the status 204 has no body. It understands a condition that compares the
// status with a constant. For all other questions, only a usual status with a body is possible; see ofResponse.

var (
	usualStatuses = numbers{{200, 999}}
	// emptyStatuses are the statuses without a body. A client does not even give its caller a status from 100 to 199. The exception is 101:
	// the body of such a response is the connection, if the server also sends the header Upgrade.
	emptyStatuses = numbers{{100, 100}, {102, 199}, {204, 204}, {304, 304}}
	// sentStatuses are the statuses with a body that a client gives its caller.
	sentStatuses = numbers{{0, 999}}.and(emptyStatuses.others())
)

// ofResponse tells if the field of a response from a server can have such a value. The fields are not independent, and most of them can tell
// that there is no body: the length 0, the status 204, or the text "204 No Content".
func (s *sources) ofResponse(field string, load ssa.Value, want []test) source {
	can := false
	switch field {
	case "StatusCode":
		can = hasNumber(usualStatuses.and(sentStatuses), want)
	case "ContentLength":
		can = hasNumber(numbers{{-1, -1}, {1, math.MaxInt64}}, want)
	}
	if !can {
		return give(Unclear)
	}
	s.from(load)
	return give(Possible)
}

// isResponseField reports whether the key is one of a field of http.Response.
func isResponseField(key engine.FieldKey) bool {
	return key.PkgPath == "net/http" && key.TypeName == "Response"
}

// hasNumber reports whether one of the numbers fulfills the tests.
func hasNumber(nums numbers, want []test) bool {
	for _, t := range want {
		if t.value == nil {
			return false
		}
		n, exact := constant.Int64Val(constant.ToInt(t.value))
		if !exact {
			return false
		}
		nums = nums.and(numbersFor(t.op, n))
	}
	return len(nums) > 0
}

// isStatusOf reports whether the free question q is about the status that a server selects for the response.
func (d *draft) isStatusOf(q question, response ssa.Value) bool {
	key := d.terms[q.about].key
	return q.ask == asksNumber && key.op == opStatus && q.known == unknown && key.a == d.term(response) && d.isServerStatus(key) && d.isFree(q)
}

// canSend tells for the two steps after a branch with the question q about a status if a server can send a status for the step.
func (d *draft) canSend(q question) (can [2]Possibility) {
	sent := d.numbers(q.about).and(sentStatuses)
	for i, nums := range []numbers{q.nums, q.nums.others()} {
		step := i
		if q.inverse {
			step = 1 - i
		}
		if can[step] = Unclear; len(sent.and(nums)) > 0 {
			can[step] = Possible
		}
	}
	return can
}

// hasNoBody reports whether each status that response can have tells that there is no body.
func (d *draft) hasNoBody(response ssa.Value) bool {
	nums, ok := d.statusesOf(response)
	return ok && len(nums.and(emptyStatuses.others())) == 0
}

// unusualStatus names the status that the server sends in the runs of d, or returns "" if a usual one is possible.
func (d *draft) unusualStatus(response ssa.Value) string {
	nums, ok := d.statusesOf(response)
	if !ok || len(nums.and(usualStatuses).and(emptyStatuses.others())) > 0 {
		return ""
	}
	nums = nums.and(sentStatuses)
	if len(nums) == 0 {
		return ""
	}
	last := nums[len(nums)-1].high
	if n, ok := nums.one(); ok {
		return fmt.Sprintf("the status %d", n)
	}
	for _, limit := range []int64{200, last + 1} {
		if nums.equal(sentStatuses.and(numbers{{math.MinInt64, limit - 1}})) {
			return fmt.Sprintf("a status below %d", limit)
		}
	}
	return fmt.Sprintf("a status such as %d", last)
}

func (d *draft) statusesOf(response ssa.Value) (nums numbers, ok bool) {
	status, ok := d.byKey[termKey{op: opStatus, a: d.term(response)}]
	if !ok {
		return nil, false
	}
	return d.numbers(status), true
}
