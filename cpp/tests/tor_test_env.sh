#!/usr/bin/env bash
# Starts a tor for the opt-in tests in test_tor.cpp and prints their environment:
#   eval "$(cpp/tests/tor_test_env.sh)" && ctest --output-on-failure
# Tor refuses a private address, so BSX_SOCKS_PROXY wants a plain socks server:
#   microsocks -p 15062 && export BSX_SOCKS_PROXY=127.0.0.1:15062

set -eu

TOR_VERSION="${TOR_VERSION:-15.0.22}"
WORK_DIR="${BSX_TOR_DIR:-${TMPDIR:-/tmp}/bsx-tor}"
SOCKS_PORT="${BSX_TOR_SOCKS_PORT:-9150}"
# The test binds this locally, so published and forwarded must be one number.
ONION_PORT=15063

mkdir -p "$WORK_DIR"
cd "$WORK_DIR"

if [ ! -x tor/tor ]; then
    archive="tor-expert-bundle-linux-x86_64-${TOR_VERSION}.tar.gz"
    echo "fetching ${archive}" >&2
    curl -fsSL -O "https://dist.torproject.org/torbrowser/${TOR_VERSION}/${archive}"
    tar xzf "$archive"
fi

mkdir -p datadir hs
chmod 700 datadir hs

cat > torrc <<EOF
SocksPort $SOCKS_PORT
DataDirectory $WORK_DIR/datadir
GeoIPFile $WORK_DIR/data/geoip
GeoIPv6File $WORK_DIR/data/geoip6
Log notice file $WORK_DIR/tor.log
HiddenServiceDir $WORK_DIR/hs
HiddenServicePort $ONION_PORT 127.0.0.1:$ONION_PORT
EOF

if ! pgrep -f "$WORK_DIR/tor/tor" > /dev/null; then
    : > tor.log
    LD_LIBRARY_PATH="$WORK_DIR/tor" nohup "$WORK_DIR/tor/tor" -f "$WORK_DIR/torrc" \
        > "$WORK_DIR/stdout.log" 2>&1 &
fi

echo "waiting for tor to bootstrap" >&2
for _ in $(seq 1 60); do
    if grep -q "Bootstrapped 100%" tor.log 2>/dev/null && [ -s hs/hostname ]; then
        break
    fi
    sleep 2
done

if ! grep -q "Bootstrapped 100%" tor.log 2>/dev/null; then
    echo "tor did not bootstrap, see $WORK_DIR/tor.log" >&2
    exit 1
fi

echo "export BSX_TOR_SOCKS=127.0.0.1:$SOCKS_PORT"
echo "export BSX_TOR_ONION=$(cat hs/hostname):$ONION_PORT"
