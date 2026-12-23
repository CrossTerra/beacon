package approval

import (
	"github.com/CrossTerra/beacon/internal/signalpeer"
	"github.com/CrossTerra/beacon/internal/statefile"
)

var (
	parseJSON               = statefile.ParseValue
	parseSignalCapabilities = signalpeer.ParseCapabilities
)
