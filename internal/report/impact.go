package report

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"
)

// Confidence levels of a finding.
const (
	// ConfidenceProven: the code that gotcha analyzed is sufficient. Each
	// run that does the evidence steps in the given order has the defect.
	// It does not tell that such a run is frequent, or that the input of
	// the program leads to it.
	ConfidenceProven = "proven"
	// ConfidenceLikely: the defect also depends on the assumptions that
	// the finding lists.
	ConfidenceLikely = "likely"
)

// Consequences of a defect, the most severe first.
const (
	ConsequenceCrash         = "crash"         // a panic or a fatal error can stop the program
	ConsequenceDeadlock      = "deadlock"      // goroutines can wait forever
	ConsequenceCorruption    = "corruption"    // memory can have an invalid or mixed value
	ConsequenceVulnerability = "vulnerability" // a client can read, change, or do something without permission
	ConsequenceWrong         = "wrong-result"  // code can use an old value, lose an update, or skip a step
	ConsequenceLeak          = "leak"          // the program keeps memory, connections, or goroutines
)

// Consequences lists the consequences, the most severe first.
var Consequences = []string{ConsequenceCrash, ConsequenceDeadlock, ConsequenceCorruption, ConsequenceVulnerability, ConsequenceWrong, ConsequenceLeak}

// Exposures tell which code of the package leads to a defect.
const (
	ExposureRequest    = "request-handler" // an HTTP handler
	ExposureBackground = "background"      // a goroutine
	ExposureStartup    = "startup"         // an init function
	ExposureCommand    = "command"         // the main function
	ExposureTest       = "test"            // only test code
	ExposureLibrary    = "library"         // code that other packages call
)

// Impact tells how sure a finding is and what it means for the program.
type Impact struct {
	Confidence string `json:"confidence,omitempty"`
	// Assumptions lists what gotcha could not see in the code. A finding
	// with an assumption has ConfidenceLikely.
	Assumptions []string `json:"assumptions,omitempty"`
	Consequence string   `json:"consequence,omitempty"`
	Exposure    string   `json:"exposure,omitempty"`
	// Trigger tells in one sentence what must occur for the defect to show.
	Trigger string `json:"trigger,omitempty"`
}

// Assume adds a condition that the analysis could not prove.
func (i *Impact) Assume(what string) {
	if !slices.Contains(i.Assumptions, what) {
		i.Assumptions = append(i.Assumptions, what)
	}
	i.Confidence = ConfidenceLikely
}

// Prove removes the assumption that the accesses of the finding are
// concurrent, because the analysis found code that makes them so.
func (i *Impact) Prove(trigger string) {
	i.Assumptions = slices.DeleteFunc(slices.Clone(i.Assumptions), func(a string) bool {
		return a == assumesConcurrent || a == assumesReaders
	})
	i.Trigger = trigger
	if len(i.Assumptions) == 0 {
		i.Assumptions, i.Confidence = nil, ConfidenceProven
	}
}

// RaceConsequence returns what two accesses to a variable of type t can do
// if no lock orders them. A value of more than one machine word can be a mix
// of two values.
func RaceConsequence(t types.Type) string {
	switch u := t.Underlying().(type) {
	case *types.Slice, *types.Interface, *types.Struct, *types.Array:
		return ConsequenceCorruption
	case *types.Basic:
		if u.Info()&(types.IsString|types.IsComplex) != 0 {
			return ConsequenceCorruption
		}
	}
	return ConsequenceWrong
}

// ReadConsequence returns what a read can do if it has no order with a write
// to the same variable. Code that uses only the length of a value does not
// use a mixed value.
func ReadConsequence(load *ssa.UnOp) string {
	if refs := load.Referrers(); refs != nil && !slices.ContainsFunc(*refs, func(ref ssa.Instruction) bool { return !usesLength(ref) }) {
		return ConsequenceWrong
	}
	return RaceConsequence(load.Type())
}

func usesLength(instr ssa.Instruction) bool {
	if call, ok := instr.(*ssa.Call); ok {
		b, ok := call.Call.Value.(*ssa.Builtin)
		return ok && (b.Name() == "len" || b.Name() == "cap")
	}
	_, debug := instr.(*ssa.DebugRef)
	return debug
}

// Worse returns the more severe of two consequences. An empty consequence
// is the least severe.
func Worse(a, b string) string {
	if b == "" || a != "" && slices.Index(Consequences, a) <= slices.Index(Consequences, b) {
		return a
	}
	return b
}

// effect describes the consequence and the exposure in one phrase, such as
// "crash in a request handler".
func (i Impact) effect() string {
	where := map[string]string{
		ExposureRequest:    " in a request handler",
		ExposureBackground: " in a background goroutine",
		ExposureStartup:    " at startup",
		ExposureCommand:    " in the command",
		ExposureTest:       " in test code",
		ExposureLibrary:    " in library code",
	}[i.Exposure]
	return strings.ReplaceAll(i.Consequence, "-", " ") + where
}

// ruleImpact is the impact that all the findings of a rule have, unless the
// analyzer knows more about one of them.
type ruleImpact struct {
	consequence string
	trigger     string
	assumes     string // what must be true for the defect, or "" if the evidence is sufficient
}

const (
	triggerTwoGoroutines = "Two goroutines run the marked code at the same time."
	triggerPath          = "The function takes the path that the evidence shows."
	assumesConcurrent    = "Another goroutine uses the same object at the same time."
	assumesReaders       = "More than one goroutine uses the read lock at the same time."
)

var ruleImpacts = map[string]ruleImpact{
	RuleUnlockedFieldAccess: {ConsequenceWrong, "The marked access runs while another goroutine changes the field under the lock.", assumesConcurrent},
	RuleUnlockedOutlier:     {ConsequenceWrong, "The marked access runs while another goroutine changes the field under the lock.", assumesConcurrent},
	RuleProtectedData:       {ConsequenceWrong, "The marked access runs while another goroutine changes the data.", assumesConcurrent},
	RuleMapAfterUnlock:      {ConsequenceCrash, "The marked use of the map runs while another goroutine changes the map under the lock.", assumesConcurrent},
	RuleWriteUnderRLock:     {ConsequenceWrong, "Two goroutines hold the read lock at the same time, and one of them does the marked write.", assumesReaders},
	RuleSelfDeadlock:        {ConsequenceDeadlock, triggerPath, ""},
	RuleLockOrder:           {ConsequenceDeadlock, "Each of two goroutines holds one of the locks and waits for the other.", "The two paths can run at the same time, for the same two locks."},
	RuleWaitWithLock:        {ConsequenceDeadlock, "The function waits while the goroutine tries to take the mutex.", "The goroutine is still running at the wait and can reach the marked place."},
	RuleLostMapEntry:        {ConsequenceWrong, "Two goroutines look for the same key at the same time, and the map has no entry for it.", "Two goroutines can use the same key at the same time."},
	RuleConnWrite:           {ConsequenceWrong, "Two goroutines write to the connection at the same time.", "The write without the mutex can run while a different goroutine writes."},
	RuleMismatchedUnlock:    {ConsequenceCrash, triggerPath, ""},
	RuleDoubleUnlock:        {ConsequenceCrash, triggerPath, ""},
	RuleMissingUnlock:       {ConsequenceDeadlock, "The function takes the marked return, and then code locks the mutex again.", ""},
	RuleCondWaitUnlocked:    {ConsequenceCrash, triggerPath, ""},

	RuleGoroutineRace:    {ConsequenceWrong, triggerTwoGoroutines, ""},
	RuleRequestRace:      {ConsequenceWrong, "Two requests run the marked code at the same time.", ""},
	RuleLazyInitRace:     {ConsequenceWrong, "Two requests run the marked code at the same time.", "No code sets the value before the first request."},
	RuleCloseRace:        {ConsequenceCrash, "One goroutine closes the channel before another goroutine sends on it or closes it.", ""},
	RuleDoubleClose:      {ConsequenceCrash, triggerPath, ""},
	RuleSendAfterClose:   {ConsequenceCrash, triggerPath, ""},
	RulePoolUseAfterPut:  {ConsequenceCorruption, "Another goroutine gets the object from the pool before the marked use.", ""},
	RulePoolAfterFailure: {ConsequenceWrong, "The request fails while the transport reads the body, and other code gets the buffer from the pool.", "The transport can read the body after the call returns, as the transport of net/http can."},
	RuleWriteAfterCopy:   {ConsequenceWrong, "Another goroutine reads the original object while this function changes it.", "Other goroutines can use the original object."},
	RulePackageAppend:    {ConsequenceCorruption, "Two goroutines call the function at the same time.", "The slice in the package variable has spare capacity, and the function can run in two goroutines at the same time."},
	RuleMixedAtomic:      {ConsequenceWrong, "The plain access runs while another goroutine does an atomic access.", assumesConcurrent},
	RuleTestEnd:          {ConsequenceCrash, "The test returns before the goroutine does the marked call.", ""},
	RuleTestFatal:        {ConsequenceWrong, "The goroutine does the marked call: only the goroutine stops, and the test continues.", ""},
	RuleWGAddInGoroutine: {ConsequenceWrong, "Wait runs before the goroutine calls Add, and thus does not wait for the goroutine.", ""},
	RuleWGAddAfterGo:     {ConsequenceCrash, "The goroutine calls Done before the marked Add.", ""},

	RuleUintptrSafepoint: {ConsequenceCorruption, "The garbage collector runs, or the stack moves, between the two conversions.", ""},
	RuleUnsafeAlign:      {ConsequenceCorruption, "The program runs the marked conversion and uses the pointer.", ""},
	RuleAtomicAlign32:    {ConsequenceCrash, "The program does the marked operation on a 32-bit platform.", "The program runs on a 32-bit platform."},
	RuleReadonlyMutation: {ConsequenceCrash, triggerPath, ""},
	RuleLegacyHeader:     {ConsequenceCorruption, "The garbage collector frees the data while only the header refers to it.", ""},
	RuleCgoNestedPtr:     {ConsequenceCrash, "The program does the marked call to C.", ""},

	RuleGoroutineLeak:          {ConsequenceLeak, "The function takes the marked return. Each such call leaves a goroutine.", ""},
	RuleMissingSignal:          {ConsequenceDeadlock, "The goroutine takes the marked return, and other code waits for its signal.", "The goroutine can take the marked return while the other code waits."},
	RuleShutdownWait:           {ConsequenceWrong, "The program stops while a request or other work is active. The work then ends before it is complete.", "The method Shutdown stops its work when its context is done, or when the program ends."},
	RuleRequestUse:             {ConsequenceWrong, "The handler returns before the goroutine comes to the marked code.", "The goroutine runs longer than the handler, and nobody expects that its work stops with the request."},
	RuleHTTPBodyLeak:           {ConsequenceLeak, "The request succeeds, and the function takes the marked return. Each such call keeps one connection.", "The response has a body."},
	RuleResourceLeak:           {ConsequenceLeak, "The function gets the resource, and takes the marked return. Each such call keeps one open. The garbage collector can close a file later, but it does not close a database resource.", ""},
	RuleUseAfterError:          {ConsequenceCrash, "The call fails, for example because of an error in the network or a missing permission.", "The call gives nil if it fails."},
	RuleEarlyUse:               {ConsequenceCrash, "The call fails, for example because of an error in the network.", "The call gives nil if it fails."},
	RuleAfterCancel:            {ConsequenceWrong, "The rest of the data is not in memory yet when the function cancels the context.", "The data is not completely in memory."},
	RuleEndedContext:           {ConsequenceWrong, "The function goes on after the end of the context.", "The call needs its context to do its work."},
	RuleReplyAfterError:        {ConsequenceWrong, "A request goes to the code that sends the error.", "The second response is a mistake."},
	RuleHeaderAfterReply:       {ConsequenceWrong, "A request goes to this code.", "The writer of the response does not keep the header and the body in a buffer."},
	RuleIterationError:         {ConsequenceWrong, "The connection fails, the context ends, or a line is too long, while the loop reads the data.", "The iterator can fail during the loop."},
	RuleCommitError:            {ConsequenceWrong, "The commit fails, for example because of a lost connection or a conflict.", "The changes of the transaction are important."},
	RuleStaleError:             {ConsequenceWrong, "The call before the check fails.", "The call can fail."},
	RuleNilError:               {ConsequenceWrong, "The function finds the failure that this branch examines.", "The caller must know about the failure."},
	RuleNilUse:                 {ConsequenceWrong, "The function finds the failure that this branch examines.", "The text of the error is important."},
	RuleShadowedError:          {ConsequenceWrong, "The call in the inner block fails.", "The function does not ignore the error on purpose."},
	RuleOnceError:              {ConsequenceWrong, "The first call fails, and other code calls the function again.", "The program calls the function again after a failure."},
	RuleUnflushedWriter:        {ConsequenceWrong, "The function takes the path to the marked statement.", "The writer keeps a part of the data until Close or Flush."},
	RuleMissingTruncate:        {ConsequenceWrong, "The file exists, and its content is longer than the new content.", "The file can exist before the call."},
	RuleTransportPerCall:       {ConsequenceLeak, "The program calls the function many times, and the server keeps its connections open.", "The program calls the function more than one time."},
	RuleShortRead:              {ConsequenceWrong, "The stream gives only a part of the data at one time.", "The stream can give its data in parts."},
	RuleWaitBeforeRead:         {ConsequenceWrong, "The command ends while the pipe still contains output.", "The program needs all the output of the command."},
	RuleSpinAfterDone:          {ConsequenceLeak, "The context ends, or other code closes the channel, while the loop runs.", "No other case stops the loop at this time."},
	RuleUnclosedPipe:           {ConsequenceLeak, "The goroutine takes the marked return.", "The reader reads until the end of the data."},
	RuleDrainedReader:          {ConsequenceWrong, "The code reads the stream a second time.", "No other code makes the stream new again between the two reads."},
	RuleWaitBeforeReceive:      {ConsequenceDeadlock, "The goroutines send more values than the channel has room for.", "More goroutines can send than the channel has room for."},
	RuleDeferredError:          {ConsequenceWrong, "The function panics, or the deferred call fails.", "The function has no other way to tell the caller about the failure."},
	RuleTypedNil:               {ConsequenceWrong, "The function that gives the pointer finds no failure.", "The caller compares the error with nil."},
	RuleRemovalInLoop:          {ConsequenceWrong, "Two elements that are one after the other must go, or an element near the end.", "The loop can remove more than one element."},
	RuleOverwrittenElement:     {ConsequenceWrong, "The loop runs more than one time.", "The loop can add more than one element."},
	RuleAtomicCheck:            {ConsequenceCrash, "Two goroutines call the function at the same time.", "Two goroutines can call the function at the same time, and they do not hold a lock."},
	RuleLostFieldWrite:         {ConsequenceWrong, "The code runs.", "The code must change the original, and not only the copy."},
	RuleLostResult:             {ConsequenceWrong, "The code runs.", "The code needs the effect of the call."},
	RuleDeferredNilError:       {ConsequenceWrong, "The function fails after the defer statement.", "An error can occur after the defer statement."},
	RuleUnitlessDuration:       {ConsequenceWrong, "The code runs.", "The code needs a longer time than a few nanoseconds."},
	RuleTrimCutset:             {ConsequenceWrong, "The text has more characters of the set next to the prefix or suffix.", "The other part of the text can start or end with one of the characters."},
	RuleTimeLayout:             {ConsequenceWrong, "The code formats or parses a time.", "Some times give a different result."},
	RuleDecimalFileMode:        {ConsequenceWrong, "The code creates or changes a file.", "The code needs the usual permissions."},
	RuleAppendAfterZeros:       {ConsequenceWrong, "The length is more than 0.", "The code does not need the empty elements at the start."},
	RuleCopyToEmpty:            {ConsequenceWrong, "The source has elements.", "The code needs the elements in the target."},
	RuleOtherSliceSort:         {ConsequenceWrong, "The code sorts the slice.", "The elements are not already in the correct order."},
	RuleLostFraction:           {ConsequenceWrong, "The code calculates the number.", "The division has a remainder."},
	RuleRandomMissesLast:       {ConsequenceWrong, "The code selects a random element.", "The last element is as good as the others."},
	RuleSwappedErrorTarget:     {ConsequenceWrong, "A call fails, and its error wraps the fixed error.", "Other code adds a text to the error with %w."},
	RuleCommandWithArguments:   {ConsequenceWrong, "The code runs the command.", "No program has a name with these spaces."},
	RuleAlwaysTrueCheck:        {ConsequenceWrong, "The code evaluates the condition.", "The two values are different."},
	RuleInvertedGuard:          {ConsequenceCrash, "The value is nil or empty.", "The value can be nil or empty."},
	RuleIndexPastCheck:         {ConsequenceCrash, "The list has the smallest length that passes the check.", "Other code does not examine the length."},
	RuleUncheckedSearch:        {ConsequenceCrash, "The text does not contain the separator.", "Other code does not examine the text."},
	RuleDurationProduct:        {ConsequenceWrong, "The code uses the product.", "The duration is not a plain number."},
	RuleWrappedErrorTest:       {ConsequenceWrong, "The called function returns the error that the test looks for.", "The called function never returns this error without the outer error."},
	RuleNilResultUse:           {ConsequenceCrash, "The function finds nothing.", "The caller does not know in a different way that the value exists."},
	RuleFailedRetry:            {ConsequenceWrong, "The first try fails.", "No other code makes a new command or a new body."},
	RuleUncheckedWalkError:     {ConsequenceCrash, "The directory does not exist, or a file disappears during the walk.", "No other code makes sure that the directory exists."},
	RuleNilMapWrite:            {ConsequenceCrash, "The code writes to the map.", "No code of a different build sets the map."},
	RuleUnreleasedSlot:         {ConsequenceDeadlock, "The function takes the marked return path one time for each slot.", "No other code releases the slot."},
	RuleStuckFlag:              {ConsequenceWrong, "The operation fails one time.", "No other code clears the flag."},
	RuleClosedResult:           {ConsequenceWrong, "The caller uses the result.", "Close does not only count the users of the object."},
	RuleFreshErrorCompare:      {ConsequenceWrong, "The function returns the error that the code expects.", "The error has no Is method that compares the text."},
	RuleRangeVariableChange:    {ConsequenceWrong, "The loop gets to the change.", "The code needs the change."},
	RuleSwappedArguments:       {ConsequenceWrong, "The code calls the function.", "The first argument is not the separator or the pattern on purpose."},
	RuleChainedContext:         {ConsequenceWrong, "The first context ends, and the loop continues.", "The loop runs after the end of the first context."},
	RuleUnhashedData:           {ConsequenceWrong, "Different data has the same hash, and the result shows the data.", "The program hashes a password or a message."},
	RuleUselessRecover:         {ConsequenceCrash, "A panic ends the program, although the code tries to stop it.", "The protected code panics."},
	RuleUnparsedFlag:           {ConsequenceWrong, "The program ignores an option.", "A user sets the flag on the command line."},
	RuleEndlessMarshal:         {ConsequenceCrash, "The stack overflows and ends the program.", "Code encodes or decodes a value of this type."},
	RuleLostBuffer:             {ConsequenceWrong, "The program loses lines or messages.", "Two lines arrive together, for example from a pipe or a fast client."},
	RuleImpossibleNotFound:     {ConsequenceWrong, "The program does not notice that the entry is missing.", "The database has no matching entry."},
	RuleSQLCount:               {ConsequenceWrong, "The call gives an error or a wrong result.", "The code runs this statement."},
	RuleShellSyntax:            {ConsequenceWrong, "The code uses the wrong path, or the command fails.", "No shell reads the text."},
	RuleJoinedURL:              {ConsequenceWrong, "The URL has no host.", "The code uses the URL."},
	RuleUselessCount:           {ConsequenceWrong, "The call does not divide or change the text.", "The text has the separator or the old text."},
	RuleLocalTimeAsUTC:         {ConsequenceWrong, "The time zone of the computer is not UTC.", "The code or a different program uses the time as a time in UTC."},
	RuleRefusedCommand:         {ConsequenceWrong, "The code runs this call.", "The command must run."},
	RuleWriteToReadOnlyFile:    {ConsequenceWrong, "The code writes to the file.", "The file must get the data."},
	RuleWrongLetterCase:        {ConsequenceWrong, "The code compares the text, or looks for the key.", "The text or the key can occur."},
	RuleUntrimmedLine:          {ConsequenceWrong, "The line ends with a newline.", "The line can have the text, or is a number or a path."},
	RuleRecursiveGlob:          {ConsequenceWrong, "The files are in a different number of folders.", "The pattern must find files in all folders."},
	RuleErrorAsJSON:            {ConsequenceWrong, "The function fails, and the code writes the error as JSON.", "The error has no exported fields and no MarshalJSON method that give the message."},
	RuleIgnoredTagOption:       {ConsequenceWrong, "The code encodes or decodes a value of this type.", "Code encodes or decodes the field."},
	RuleNoContentBody:          {ConsequenceWrong, "The handler sends this response.", "A client needs the body."},
	RuleMixedTimeUnits:         {ConsequenceWrong, "The code uses the result of the calculation.", "The code does not use a duration as a plain number with the other unit."},
	RuleWrongAddress:           {ConsequenceWrong, "The code calls the function.", "The configuration gives no different address."},
	RuleFatalInHandler:         {ConsequenceCrash, "The call before log.Fatal fails during a request.", "The program serves more than one request."},
	RuleEmptyJSON:              {ConsequenceWrong, "The code encodes or decodes a value of this type.", "The code needs the values of the fields."},
	RuleTargetWithoutPointer:   {ConsequenceWrong, "The code calls the function.", "The type of the value has no method that sets the result."},
	RuleReplyAfterBind:         {ConsequenceWrong, "A client sends a request that the handler cannot read.", "The clients examine the status of the reply."},
	RuleMiddlewareWithoutAbort: {ConsequenceWrong, "The middleware refuses a request, for example a request without a token.", "The next handlers do not examine the permission."},
	RuleWildcardCredentials:    {ConsequenceWrong, "A web page sends a request with cookies to this server.", "A web page of a different origin sends cookies to this server."},
	RuleTokenKey:               {ConsequenceWrong, "The code signs or examines a token. The call always fails.", "The program runs this code."},
	RuleEarlyEnv:               {ConsequenceWrong, "The value is only in the file, and not in the environment of the process.", "The value is not in the environment of the process, as it can be in a container."},
	RuleZeroField:              {ConsequenceWrong, "The row has a different value in this field.", "The code needs this field, and does not only show the default value."},
	RuleRequestInSQL:           {ConsequenceVulnerability, "A client sends a text that contains SQL.", "No other code examines the text of the request first."},
	RuleRequestInPath:          {ConsequenceVulnerability, "A client sends a text that contains `../`.", "No other code examines the text of the request first."},
	RuleCountAfterOffset:       {ConsequenceWrong, "The offset is not 0, as on the second page.", "The offset can be more than 0."},
	RuleRequestInCommand:       {ConsequenceVulnerability, "A client sends a text with a character such as `;` or `$`.", "No other code examines the text of the request first."},
	RuleRequestInRedirect:      {ConsequenceVulnerability, "A person opens a link that a different person made.", "No other code examines the text of the request first."},
	RuleConstantTokenKey:       {ConsequenceVulnerability, "A person who knows the source code makes a token.", "The program uses this key in production."},
	RuleTimingCompare:          {ConsequenceVulnerability, "An attacker sends many requests and measures the time.", "The other value comes from a client."},
	RuleArchivePath:            {ConsequenceVulnerability, "The program extracts an archive with a name such as `../../file`.", "The archive can come from a different person."},
	RuleRequestInHTML:          {ConsequenceVulnerability, "A person opens a link that contains a script.", "No other code examines the text of the request first."},
	RulePlainPassword:          {ConsequenceVulnerability, "A person reads the database or a backup.", "The client does not send a hash of the password."},
	RuleWeakPasswordHash:       {ConsequenceVulnerability, "A person gets a copy of the database or of a backup.", "The passwords are those of persons, and not long random texts."},
	RulePredictableSecret:      {ConsequenceVulnerability, "An attacker calculates the results for each possible seed.", "The result protects something, such as a session or an account."},
	RuleReflectedOrigin:        {ConsequenceVulnerability, "A user with a session opens a page of an attacker.", "The server knows the user by a cookie, and not by a header such as Authorization."},
	RuleNoneCookie:             {ConsequenceWrong, "The server sends the cookie to a browser.", "The client is a browser, and no proxy adds the attribute Secure."},
	RuleWrongTokenTime:         {ConsequenceVulnerability, "An attacker gets an old token.", "The server does not examine the age of the token in a different way."},
	RuleConstantIV:             {ConsequenceVulnerability, "The code encrypts more than one message with the same key.", "No protocol of a different program gives the constant."},
	RuleBusyWait:               {ConsequenceLeak, "No other goroutine changed the state yet.", "The code does not want to wait without a pause, as a spin lock does."},
	RuleOutsideTransaction:     {ConsequenceWrong, "The transaction rolls back after the write, or has a lock that the write needs.", "The write is a part of the work of the transaction."},
	RuleDeferInLoop:            {ConsequenceLeak, "The loop runs many times before the function returns.", "The loop runs many times."},
}

// RuleImpact returns the impact that the findings of a rule have by default.
// It has no exposure: that depends on the code.
func RuleImpact(rule string) Impact {
	r := ruleImpacts[rule]
	i := Impact{Confidence: ConfidenceProven, Consequence: r.consequence, Trigger: r.trigger}
	if r.assumes != "" {
		i.Assume(r.assumes)
	}
	return i
}

// impactOf returns the impact of a new finding of a rule. The positions are
// those of the finding and of its evidence.
func impactOf(pass *analysis.Pass, rule string, positions []token.Pos) Impact {
	i := RuleImpact(rule)
	i.Exposure = exposure(pass, positions)
	return i
}

// exposure returns the most exposed code of the package that leads to one of
// the positions. It follows the references between the functions of the
// package. It does not see the code of other packages.
func exposure(pass *analysis.Pass, positions []token.Pos) string {
	if len(pass.Files) == 0 || pass.TypesInfo == nil {
		return ""
	}
	if isTestCode(pass, positions[0]) {
		return ExposureTest
	}
	g := newCodeGraph(pass)
	var work []ast.Node
	seen := make(map[ast.Node]bool)
	// own holds the function literals that contain the evidence. A go
	// statement in the defective code does not tell where that code runs.
	own := make(map[ast.Node]bool)
	visit := func(n ast.Node) {
		if n != nil && !seen[n] {
			seen[n] = true
			work = append(work, n)
		}
	}
	for _, pos := range positions {
		n := g.enclosing(pos)
		if _, lit := n.(*ast.FuncLit); lit {
			own[n] = true
		}
		visit(n)
	}
	found := make(map[string]bool)
	for len(work) > 0 {
		n := work[0]
		work = work[1:]
		if e := g.entry(n); e != "" && !(e == ExposureBackground && own[n]) {
			found[e] = true
		}
		for _, user := range g.users[n] {
			visit(user)
		}
	}
	for _, e := range []string{ExposureRequest, ExposureBackground, ExposureCommand, ExposureStartup} {
		if found[e] {
			return e
		}
	}
	return ExposureLibrary
}

// isTestCode reports whether a file is a test, or a helper of tests.
func isTestCode(pass *analysis.Pass, pos token.Pos) bool {
	for _, file := range pass.Files {
		if pos < file.FileStart || file.FileEnd < pos {
			continue
		}
		if strings.HasSuffix(pass.Fset.Position(file.FileStart).Filename, "_test.go") {
			return true
		}
		return slices.ContainsFunc(file.Imports, func(i *ast.ImportSpec) bool { return i.Path.Value == `"testing"` })
	}
	return false
}

// codeGraph holds which functions of a package refer to which others. Its
// nodes are *ast.FuncDecl and *ast.FuncLit.
type codeGraph struct {
	pass  *analysis.Pass
	nodes []ast.Node
	// users holds, for each function, the functions that refer to it. For a
	// function literal, that is the function around it.
	users map[ast.Node][]ast.Node
	async map[ast.Node]bool // a go statement starts the function
}

func newCodeGraph(pass *analysis.Pass) *codeGraph {
	g := &codeGraph{pass: pass, users: make(map[ast.Node][]ast.Node), async: make(map[ast.Node]bool)}
	decls := make(map[types.Object]ast.Node)
	for _, file := range pass.Files {
		for _, d := range file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok {
				decls[pass.TypesInfo.Defs[fn.Name]] = fn
			}
		}
	}
	target := func(e ast.Expr) ast.Node {
		switch x := ast.Unparen(e).(type) {
		case *ast.FuncLit:
			return x
		case *ast.Ident:
			return decls[pass.TypesInfo.Uses[x]]
		case *ast.SelectorExpr:
			return decls[pass.TypesInfo.Uses[x.Sel]]
		}
		return nil
	}
	for _, file := range pass.Files {
		var stack []ast.Node // the functions around the current node
		var parents []ast.Node
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				last := parents[len(parents)-1]
				parents = parents[:len(parents)-1]
				if len(stack) > 0 && stack[len(stack)-1] == last {
					stack = stack[:len(stack)-1]
				}
				return true
			}
			parents = append(parents, n)
			var outer ast.Node
			if len(stack) > 0 {
				outer = stack[len(stack)-1]
			}
			switch x := n.(type) {
			case *ast.FuncDecl, *ast.FuncLit:
				g.nodes = append(g.nodes, n)
				if outer != nil {
					g.users[n] = append(g.users[n], outer)
				}
				stack = append(stack, n)
			case *ast.GoStmt:
				if fn := target(x.Call.Fun); fn != nil {
					g.async[fn] = true
				}
			case *ast.Ident:
				if fn := decls[pass.TypesInfo.Uses[x]]; fn != nil && outer != nil {
					g.users[fn] = append(g.users[fn], outer)
				}
			}
			return true
		})
	}
	return g
}

// enclosing returns the innermost function around pos, or nil.
func (g *codeGraph) enclosing(pos token.Pos) ast.Node {
	var best ast.Node
	for _, n := range g.nodes {
		if n.Pos() <= pos && pos < n.End() && (best == nil || best.Pos() <= n.Pos()) {
			best = n
		}
	}
	return best
}

// entry returns the exposure of a function that starts by itself, or "".
func (g *codeGraph) entry(n ast.Node) string {
	var typ *ast.FuncType
	switch x := n.(type) {
	case *ast.FuncLit:
		typ = x.Type
	case *ast.FuncDecl:
		typ = x.Type
		if x.Recv == nil && x.Name.Name == "main" && g.pass.Pkg.Name() == "main" {
			return ExposureCommand
		}
		if x.Recv == nil && x.Name.Name == "init" {
			return ExposureStartup
		}
	}
	if g.isHandler(typ) {
		return ExposureRequest
	}
	if g.async[n] {
		return ExposureBackground
	}
	return ""
}

// isHandler reports whether a function has the parameters of an
// http.HandlerFunc.
func (g *codeGraph) isHandler(typ *ast.FuncType) bool {
	var params []types.Type
	for _, field := range typ.Params.List {
		for range max(len(field.Names), 1) {
			params = append(params, g.pass.TypesInfo.TypeOf(field.Type))
		}
	}
	return len(params) == 2 && params[0] != nil && params[1] != nil &&
		types.TypeString(params[0], nil) == "net/http.ResponseWriter" && types.TypeString(params[1], nil) == "*net/http.Request"
}
