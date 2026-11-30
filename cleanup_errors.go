package secureauth

import "log"

// Only for secondary cleanup failures; never use for writes, commits or auth.
func recordCleanupError(err error) {
 if err != nil { log.Print("secondary resource cleanup failed") }
}
