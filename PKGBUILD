pkgname=yafuzzer-watchdog
pkgver=0.1.r0.g6f68c51
pkgrel=1
pkgdesc='Run and monitor local fuzzing sessions with the Yafuzzer watchdog'
arch=('x86_64' 'aarch64')
url='https://github.com/yafuzzer/yafuzzer-watchdog'
license=('MIT')
makedepends=('go>=1.22' 'git')
options=('!debug' '!lto')
source=("$pkgname::git+$url.git#branch=main")
sha256sums=('SKIP')

pkgver() {
  cd "$srcdir/$pkgname"
  git describe --tags --long --match 'v[0-9]*' |
    sed 's/^v//;s/-/.r/;s/-/./'
}

prepare() {
  # Keep Go's writable caches inside makepkg's build directory.
  export GOPATH="$srcdir/go"
  export GOCACHE="$srcdir/go-build"
  export GOPROXY=off
  export GOTOOLCHAIN=local
}

build() {
  cd "$srcdir/$pkgname"
  CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags='-s -w' -o yafwd ./cmd/yafwd
}

check() {
  cd "$srcdir/$pkgname"
  CGO_ENABLED=0 go test -mod=readonly ./...
}

package() {
  cd "$srcdir/$pkgname"
  install -Dm755 yafwd "$pkgdir/usr/bin/yafwd"
  install -Dm644 LICENSE "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
  install -Dm644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
  install -Dm644 docs/development.md "$pkgdir/usr/share/doc/$pkgname/development.md"
}
