pkgname=yafuzzer-watchdog
pkgver=0.1.1
pkgrel=1
pkgdesc='Run and monitor local fuzzing sessions with the Yafuzzer watchdog'
arch=('x86_64' 'aarch64')
url='https://github.com/yafuzzer/yafuzzer-watchdog'
license=('MIT')
makedepends=('go>=1.22')
options=('!debug' '!lto')

prepare() {
  export GOPATH="$srcdir/go"
  export GOCACHE="$srcdir/go-build"
  export GOPROXY=off
  export GOTOOLCHAIN=local
}

build() {
  cd "$startdir"
  CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags='-s -w' -o "$srcdir/yafwd" ./cmd/yafwd
}

check() {
  cd "$startdir"
  # makepkg may create an inaccessible pkg/ directory under the checkout.
  CGO_ENABLED=0 go test -mod=readonly ./cmd/... ./internal/...
}

package() {
  install -Dm755 "$srcdir/yafwd" "$pkgdir/usr/bin/yafwd"
  install -Dm644 "$startdir/LICENSE" "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
  install -Dm644 "$startdir/README.md" "$pkgdir/usr/share/doc/$pkgname/README.md"
  install -Dm644 "$startdir/docs/development.md" "$pkgdir/usr/share/doc/$pkgname/development.md"
}
