#!/usr/bin/env bash
# Stage exactly the files installed by the local Arch recipe.
set -eo pipefail
startdir=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
srcdir=$work/src
pkgdir=$work/root
mkdir -p "$srcdir" "$pkgdir" dist
source ./PKGBUILD
[[ "$pkgver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
if [[ -n ${TAG:-} ]]; then
  [[ "${TAG#v}" == "$pkgver" ]] || { echo "Tag does not match PKGBUILD" >&2; exit 1; }
fi
if declare -F prepare >/dev/null; then prepare; fi
(build)
(check)
(package)
case "$(uname -m)" in
  x86_64) debarch=amd64 ;;
  aarch64) debarch=arm64 ;;
  *) exit 1 ;;
esac
stem="${pkgname}_${pkgver}-${pkgrel}_$debarch"
mkdir -p "$work/deb/DEBIAN"
cp -a "$pkgdir/." "$work/deb/"
cat > "$work/deb/DEBIAN/control" <<CONTROL
Package: $pkgname
Version: $pkgver-$pkgrel
Architecture: $debarch
Maintainer: Yafuzzer <yafuzzer@users.noreply.github.com>
Homepage: $url
Description: $pkgdesc
CONTROL

dpkg-deb --root-owner-group --build "$work/deb" "dist/$stem.deb"
dpkg-deb --contents "dist/$stem.deb"

cat > "$work/package.spec" <<SPEC
Name: $pkgname
Version: $pkgver
Release: $pkgrel
Summary: $pkgdesc
License: ${license[0]:-NOASSERTION}
URL: $url

%global debug_package %{nil}
%description
$pkgdesc

%install
mkdir -p %{buildroot}
cp -a "$pkgdir/." %{buildroot}/


%files
SPEC
find "$pkgdir" -type f -printf '/%P\n' | sort | sed 's|^/etc/|%config(noreplace) /etc/|' >> "$work/package.spec"
rpmbuild -bb --define "_topdir $work/rpmbuild" "$work/package.spec"
cp "$work"/rpmbuild/RPMS/*/*.rpm dist/
rpm -qpl dist/*.rpm
cd dist
sha256sum *.deb *.rpm > "SHA256SUMS-$debarch"
sha256sum --check "SHA256SUMS-$debarch"
