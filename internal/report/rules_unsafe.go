package report

var unsafeRules = []RuleInfo{
	{
		ID:          RuleUnsafeAlign,
		Module:      ModuleUnsafe,
		Severity:    SeverityWarning,
		Summary:     "Cast of an unsafe.Pointer that accesses memory after an object, or misaligns a pointer",
		Finds:       `A pointer cast that accesses memory after an object, or misaligns a pointer`,
		Cause:       "The object is too small, or not aligned, for the target type.",
		Fix:         "Make the object with the target type, or use encoding/binary to read and write its bytes.",
		Consequence: ConsequenceCorruption,
		Trigger:     "The program runs the marked conversion and uses the pointer.",
		Shows:       "The types tell the size and the alignment of the object and of the target.",
	},
	{
		ID:          RuleAtomicAlign32,
		Module:      ModuleUnsafe,
		Severity:    SeverityWarning,
		Summary:     "64-bit atomic operation on a field that is not 64-bit aligned on 32-bit platforms",
		Finds:       `A 64-bit atomic operation on a field that is misaligned on 32-bit platforms. To prove the defect, gotcha checks a 32-bit build without downloading modules (GOPROXY=off); if a module for that platform is not cached, the finding stays likely`,
		Fix:         "Move the field to the start of the struct, or use atomic.Int64 or atomic.Uint64.",
		Consequence: ConsequenceCrash,
		Trigger:     "The program does the marked operation on a 32-bit platform.",
		Assumes:     Assumes32Bit,
	},
	{
		ID:          RuleReadonlyMutation,
		Module:      ModuleUnsafe,
		Severity:    SeverityError,
		Summary:     "Write to a byte slice that aliases a string",
		Finds:       `A write to a byte slice that aliases a string`,
		Cause:       "String memory is immutable.",
		Fix:         "Copy the string to a new byte slice before you change it.",
		Consequence: ConsequenceCrash,
		Trigger:     triggerPath,
		Shows:       "The function makes the slice from a string, and then writes to it.",
	},
}
