package errorjson

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/gin-gonic/gin"
)

type Reply struct{ Err error }

func Fixed(c *gin.Context, w io.Writer) {
	if err := c.ShouldBindJSON(nil); err != nil {
		c.JSON(400, gin.H{"error": err}) // want "use err.Error"
		return
	}
	_, err := os.ReadFile("a")
	if err == nil {
		return
	}
	c.JSON(400, err)                                                                    // want "use err.Error"
	json.NewEncoder(w).Encode(map[string]any{"code": 1, "error": err /* the reason */}) // want "use err.Error"
	json.Marshal(errors.New("a"))                                                       // want "use err.Error"
	failure := fmt.Errorf("a: %w", err)
	json.Marshal(failure) // want "use err.Error"
}

// NotFixed has code where err can be nil, or where a string is not possible.
func NotFixed(c *gin.Context, data any) {
	_, err := os.ReadFile("a")
	early := gin.H{"error": err}
	if err != nil {
		c.JSON(500, early)                             // want "use err.Error"
		c.JSON(500, Reply{Err: err})                   // want "use err.Error"
		c.JSON(500, map[string]error{"error": err})    // want "use err.Error"
		c.JSON(500, gin.H{"error": err, "data": data}) // want "use err.Error"
		var value any = err
		c.JSON(500, value) // want "use err.Error"
	}
	c.JSON(200, gin.H{"error": err}) // no finding: the error can be nil
}
