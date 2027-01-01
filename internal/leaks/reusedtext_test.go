package leaks_test

import (
	"testing"

	"github.com/ryanfowler/gotcha/internal/report"
)

func TestReusedRequestText(t *testing.T) {
	t.Parallel()
	runFiles(t, report.RuleReusedRequestText, withFiber(map[string]string{
		"p/p.go": `package p

import (
	"strings"
	"sync"

	"github.com/gofiber/fiber/v2"
)

type User struct {
	ID    string
	Count int
}

var (
	users  = map[string]User{}
	list   []User
	last   string
	hidden sync.Map
	total  int
)

func saveBytes(b []byte)      {}
func save(id string)          {}
func saveAll(u *User)         {}
func find(id string) *User    { return nil }
func count(n int, b []string) {}

type server struct {
	mu    sync.Mutex
	rooms map[string]map[string]bool
}

func (s *server) join(c *fiber.Ctx) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := strings.TrimSpace(c.Params("id"))
	if s.rooms[id] == nil {
		s.rooms[id] = map[string]bool{} // want "a map for all requests keeps the result of c.Params"
	}
	s.rooms["all"][c.Query("name")] = true // want "a map for all requests keeps the result of c.Query"
	return nil
}

func add(c *fiber.Ctx) error {
	user := User{ID: c.Params("id")}
	list = append(list, user) // want "a variable for all requests keeps the result of c.Params"
	last = strings.Split(c.Get("X-Name"), ",")[0] // want "a variable for all requests keeps the result of c.Get"
	hidden.Store(c.Params("id"), 1) // want "a map for all requests keeps the result of c.Params"
	users["x"] = User{ID: c.Query("id")} // want "a map for all requests keeps the result of c.Query"
	return nil
}

func start(c *fiber.Ctx) error {
	id := c.Params("id")
	if id == "" {
		id = "none"
	}
	go save(id) // want "a goroutine keeps the result of c.Params"
	user := &User{ID: c.Cookies("id")}
	go func() { saveAll(user) }() // want "a goroutine keeps the result of c.Cookies"
	return nil
}

func keepsBody(c *fiber.Ctx) error {
	go saveBytes(c.Body()) // want "copy it with bytes.Clone"
	return nil
}

func copiesLate(c *fiber.Ctx) error {
	id := c.Params("id")
	go func() { save(id) }() // want "a goroutine keeps the result of c.Params"
	id = strings.Clone(id)
	return nil
}

func replacesOnePath(c *fiber.Ctx) error {
	id := c.Params("id")
	if c.Query("copy") != "" {
		id = strings.Clone(id)
	}
	go func() { save(id) }() // want "a goroutine keeps the result of c.Params"
	return nil
}

func replacesInLoop(c *fiber.Ctx) error {
	var id string
	for range 2 {
		go func() { save(id) }() // want "a goroutine keeps the result of c.Params"
		id = "none"
		id = c.Params("id")
	}
	return nil
}

func storesOnePath(c *fiber.Ctx) error {
	id := "none"
	if c.Query("fast") != "" {
		id = c.Params("id")
	}
	go func() { save(id) }() // want "a goroutine keeps the result of c.Params"
	return nil
}

func storesField(c *fiber.Ctx) error {
	var user User
	user.ID = c.Params("id")
	user.Count = 1
	go func() { saveAll(&user) }() // want "a goroutine keeps the result of c.Params"
	return nil
}

func storesInClosure(c *fiber.Ctx) error {
	var id string
	set := func() { id = c.Params("id") }
	set()
	go func() { save(id) }()
	return nil
}

func copiesValue(c *fiber.Ctx) error {
	id := c.Params("id")
	old := id
	id = strings.Clone(id)
	go func() { save(id) }()
	go save(old) // want "a goroutine keeps the result of c.Params"
	return nil
}

func storesLater(c *fiber.Ctx) error {
	user := User{ID: "none"}
	users["x"] = user
	go func() { saveAll(&user) }() // want "a goroutine keeps the result of c.Params"
	user.ID = c.Params("id")
	return nil
}

func removesOther(c *fiber.Ctx) error {
	names := map[string]User{}
	delete(names, "x")
	users[c.Params("id")] = User{} // want "a map for all requests keeps the result of c.Params"
	return nil
}

func handler() fiber.Handler {
	seen := map[string]int{}
	return func(c *fiber.Ctx) error {
		seen[c.Params("id")]++ // want "a map for all requests keeps the result of c.Params"
		return nil
	}
}

// Correct code.

func copies(c *fiber.Ctx) error {
	id := strings.Clone(c.Params("id"))
	users[id] = User{ID: id}
	users["u-"+c.Params("id")] = User{}
	last = string([]byte(c.Params("id")))
	total = len(c.Params("id"))
	go save(id)
	go save("u-" + c.Query("id"))
	return nil
}

func local(c *fiber.Ctx) error {
	names := map[string]string{}
	names["id"] = c.Params("id")
	var stored sync.Map
	stored.Store(c.Params("id"), 1)
	user := find(c.Params("id"))
	user.ID = c.Params("id")
	return nil
}

func replaces(c *fiber.Ctx) error {
	id := c.Params("id")
	if id == "" {
		return nil
	}
	id = strings.Clone(id)
	go func() { save(id) }()
	return nil
}

func replacesAfterReturn(c *fiber.Ctx) error {
	var id string
	if c.Params("fast") != "" {
		id = c.Params("id")
		return c.SendString(id)
	}
	id = "anonymous"
	go func() { save(id) }()
	return nil
}

func replacesEachPath(c *fiber.Ctx) error {
	id := c.Params("id")
	if c.Query("copy") != "" {
		id = strings.Clone(id)
	} else {
		id = "none"
	}
	go func() { save(id) }()
	return nil
}

func replacesStruct(c *fiber.Ctx) error {
	var user User
	user.ID = c.Params("id")
	user = User{ID: "none"}
	go func() { saveAll(&user) }()
	return nil
}

func replacesArray(c *fiber.Ctx) error {
	var ids [2]string
	ids[0] = c.Params("id")
	ids = [2]string{}
	go func() { save(ids[0]) }()
	return nil
}

func replacesElement(c *fiber.Ctx) error {
	var ids [2]string
	ids[0] = c.Params("id")
	ids[1] = "none"
	go func() { save(ids[0]) }() // want "a goroutine keeps the result of c.Params"
	return nil
}

func replacesField(c *fiber.Ctx) error {
	var user User
	if c.Query("fast") != "" {
		user.ID = c.Params("id")
		return c.SendString(user.ID)
	}
	go func() { saveAll(&user) }()
	return nil
}

func waits(c *fiber.Ctx) error {
	id := c.Params("id")
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		save(id)
	}()
	wg.Wait()
	return nil
}

func locks(c *fiber.Ctx) error {
	id := c.Params("id")
	users[id] = User{}
	defer delete(users, id)
	return nil
}

func reads(c *fiber.Ctx) error {
	user := users[c.Params("id")]
	user.Count++
	users["x"] = user
	return nil
}
`,
	}), "p")
}
