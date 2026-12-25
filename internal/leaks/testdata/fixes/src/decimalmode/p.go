package decimalmode

import (
	"io/fs"
	"os"
)

type options struct{ mode os.FileMode }

func Fixed(name string, data []byte, info fs.FileInfo) os.FileMode {
	os.WriteFile(name, data, 644)            // want "the file mode 644 is a decimal number"
	os.MkdirAll(name, 755)                   // want "the file mode 755"
	os.WriteFile(name, data, 600)            // want "the file mode 600"
	os.Mkdir(name, 700)                      // want "the file mode 700"
	os.Chmod(name, 666)                      // want "the file mode 666"
	os.Chmod(name, os.FileMode(777))         // want "the file mode 777"
	os.Chmod(name /* everybody */, 444)      // want "the file mode 444"
	os.Chmod(name, os.ModeSticky|(755))      // want "the file mode 755"
	var mode os.FileMode = 640               // want "the file mode 640"
	mode = 750                               // want "the file mode 750"
	_ = options{mode: 400}                   // want "the file mode 400"
	if mode == 500 || info.Mode()&777 == 0 { // want "the file mode 500" "the file mode 777"
		return 711 // want "the file mode 711"
	}
	return mode
}

// NotFixed has numbers that are possibly correct, or that are not modes.
func NotFixed(name string, mode os.FileMode) os.FileMode {
	os.Chmod(name, 432) // want "it is equal to the octal mode 0660"
	os.Chmod(name, 504) // want "it is equal to the octal mode 0770"
	os.Chmod(name, 365) // want "it is equal to the octal mode 0555"
	os.Chmod(name, 200) // want "the file mode 200"
	mode += 600         // want "the file mode 600"
	return mode / 700   // want "the file mode 700"
}
