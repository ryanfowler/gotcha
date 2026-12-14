package races

// SetModelsOff disables or enables the models of the standard library.
// With the models off, the analysis knows only what it derives from the
// source of a package.
func SetModelsOff(off bool) { modelsOff = off }
