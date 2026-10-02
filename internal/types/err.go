package types

import "fmt"

var ErrKeyDoesNotMatchConfig = fmt.Errorf("the CA key is not the one key_config describes")
var ErrInvalidCurve = fmt.Errorf("invalid curve name")
var ErrInvalidCaId = fmt.Errorf("invalid ca id")
var ErrInvalidKeyType = fmt.Errorf("invalid key type")
var ErrInvalidConfig = fmt.Errorf("invalid configuration")
