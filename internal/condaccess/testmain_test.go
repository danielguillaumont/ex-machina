package condaccess

import (
	"os"
	"testing"

	"github.com/danielguillaumont/ex-machina/internal/nonet"
)

// TestMain keeps these tests off the network (see internal/nonet).
func TestMain(m *testing.M) { os.Exit(nonet.Run(m)) }
