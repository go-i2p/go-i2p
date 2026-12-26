module github.com/go-i2p/go-i2p

go 1.26.8

require (
	github.com/beevik/ntp v1.5.0
	github.com/charmbracelet/bubbletea v1.3.10
	github.com/charmbracelet/lipgloss v1.1.0
	github.com/go-i2p/common v0.1.70002-0.20261119215643-04ce16da67a0
	github.com/go-i2p/crypto v0.1.70002-0.20261118201949-96ca77ddd35f
	github.com/go-i2p/go-i2cp v0.1.70002-0.20261226185610-03659634144c
	github.com/go-i2p/go-nat-listener v0.1.70002-0.20261015233531-1e3cbd432928
	github.com/go-i2p/go-noise v0.1.70002-0.20261226113558-97cbd3191edc
	github.com/go-i2p/go-streaming v0.1.70002-0.20261226210337-c04d92ce1acd
	github.com/go-i2p/go-unzip v0.0.0-20260908193701-6ecb33740b07
	github.com/go-i2p/i2p-control v0.1.70002-0.20261108045300-3db14e029991
	github.com/go-i2p/i2ptui v0.1.70001
	github.com/go-i2p/logger v0.1.70001
	github.com/go-i2p/noise v1.1.70001-0.20261118202026-19560feb154e
	github.com/go-i2p/su3 v0.1.70002-0.20261118212449-87c810d364df
	github.com/samber/oops v1.23.1
	github.com/spf13/cobra v1.10.2
	github.com/spf13/viper v1.21.0
	github.com/stretchr/testify v1.12.1
	go.step.sm/crypto v0.90.0
	golang.org/x/crypto v0.57.0
	golang.org/x/time v0.16.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/atotto/clipboard v0.1.4 // indirect
	github.com/aymanbagabas/go-osc52/v2 v2.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/charmbracelet/bubbles v1.0.0 // indirect
	github.com/charmbracelet/colorprofile v0.4.3 // indirect
	github.com/charmbracelet/x/ansi v0.11.8 // indirect
	github.com/charmbracelet/x/cellbuf v0.0.15 // indirect
	github.com/charmbracelet/x/term v0.2.2 // indirect
	github.com/clipperhouse/displaywidth v0.11.0 // indirect
	github.com/clipperhouse/uax29/v2 v2.7.0 // indirect
	github.com/dchest/siphash v1.2.3 // indirect
	github.com/erikgeiser/coninput v0.0.0-20211004153227-1c3628e74d0f // indirect
	github.com/fsnotify/fsnotify v1.10.1 // indirect
	github.com/go-i2p/elgamal v0.1.70001 // indirect
	github.com/go-i2p/go-i2pcontrol v0.1.9-0.20260607233455-950087a3858f // indirect
	github.com/go-i2p/path v0.1.70002-0.20261221235522-54ef939f5a12 // indirect
	github.com/go-i2p/pool v0.1.70002-0.20261118051347-c9735934f8df // indirect
	github.com/go-viper/mapstructure/v2 v2.5.0 // indirect
	github.com/huin/goupnp v1.3.0 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/jackpal/go-nat-pmp v1.1.0 // indirect
	github.com/lucasb-eyer/go-colorful v1.4.1 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/mattn/go-localereader v0.0.1 // indirect
	github.com/mattn/go-runewidth v0.0.29 // indirect
	github.com/muesli/ansi v0.0.0-20230316100256-276c6243b2f6 // indirect
	github.com/muesli/cancelreader v0.2.2 // indirect
	github.com/muesli/termenv v0.16.0 // indirect
	github.com/oklog/ulid/v2 v2.1.2 // indirect
	github.com/pelletier/go-toml/v2 v2.4.3 // indirect
	github.com/rivo/uniseg v0.4.7 // indirect
	github.com/sagikazarmark/locafero v0.12.0 // indirect
	github.com/samber/lo v1.53.0 // indirect
	github.com/sirupsen/logrus v1.10.2 // indirect
	github.com/spf13/afero v1.15.0 // indirect
	github.com/spf13/cast v1.10.0 // indirect
	github.com/spf13/pflag v1.0.10 // indirect
	github.com/subosito/gotenv v1.6.0 // indirect
	github.com/xo/terminfo v1.0.0 // indirect
	github.com/ybbus/jsonrpc/v2 v2.1.7 // indirect
	go.opentelemetry.io/otel v1.46.0 // indirect
	go.opentelemetry.io/otel/trace v1.46.0 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/net v0.59.0 // indirect
	golang.org/x/sync v0.23.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/text v0.42.0 // indirect
)

retract (
	v0.1.70001
	v0.1.70000
	v0.1.59999
	v0.1.5999
	v0.1.599
)

// github.com/go-i2p/go-noise is developed alongside this repo. The require line
// above records the published version. The local ../go-noise replace is kept
// commented for local co-development; CI and published builds resolve the
// require line (the replace directory does not exist in CI, so an active
// replace there fails the build — Phase-0 hygiene).
//replace github.com/go-i2p/go-noise => ../go-noise

// github.com/go-i2p/noise is developed alongside this repo, like the sibling
// modules replaced below. The require line above records the published version
// to use once the SSU2 data-phase key fix (see docs/ssu2-experimental.md) is
// tagged; until then the checkout supplies it.
//replace github.com/go-i2p/noise => ../noise

//replace github.com/go-i2p/common => ../common

//replace github.com/go-i2p/crypto => ../crypto

//replace github.com/go-i2p/path => ../path

//replace github.com/go-i2p/pool => ../pool
