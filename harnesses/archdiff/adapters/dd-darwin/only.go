package adapter

import "os"

func adxOnly() string { return os.Getenv("ADX_ONLY") }
