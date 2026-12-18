#!/usr/bin/env bash
# SITL for the ESCs page: everything real except the flight controller and ESCs.
#
# The Docker harness runs ARK-OS's nginx config, autopilot-manager, the unit's claim
# and release scripts against the systemctl shim, and the real `ark32-cli serve` binary,
# which opens a PTY through node-serialport where ark32-cli's simulator plays an ArduPilot
# flight controller with four ESCs. Neither PX4 nor ArduPilot can do ESC passthrough
# in their own SITL, so this is as far as simulation goes; the bench (HITL) covers the
# rest.
#
# Usage:
#   ARK32_CONFIGURATOR=~/code/ark/ark32-configurator bash test/esc_sitl.sh
#   ARK32_DIR=<extracted ark32-configurator-device archive> ARK32_CONFIGURATOR=... bash test/esc_sitl.sh
#
# Without ARK32_DIR it builds one from the configurator checkout (its device UI and
# device archive; a few minutes). The browser part needs that checkout's
# Playwright and a system Chrome. Leaves the harness running; `bash test/run.sh down`.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONF="${ARK32_CONFIGURATOR:?set ARK32_CONFIGURATOR to an ark32-configurator checkout}"
CONF="$(cd "$CONF" && pwd)"
APP=ark-os-test-app
BASE=http://localhost:8080
BRIDGE=ws://localhost:8080/ark32-configurator/ws

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

FAIL=0
fail() { printf '  FAIL  %s\n' "$1"; FAIL=1; }
pass() { printf '  ok    %s\n' "$1"; }
router() { docker exec "$APP" systemctl is-active mavlink-router 2>/dev/null; }
masked() { docker exec "$APP" python3 -c 'import json; print(json.load(open("/run/ark-os-test/units.json"))["mavlink-router"].get("masked", False))'; }
bridge() { curl -sf "$BASE/ark32-configurator/api/bridge"; }

if [ -z "${ARK32_DIR:-}" ]; then
    ARK32_DIR="$(mktemp -d)/ark32-configurator"   # kept: the harness mounts it
    echo "==> building the ark32-configurator device archive from $CONF"
    (cd "$CONF" && yarn generate:device > /dev/null && node scripts/build-device-archive.mjs --ui .output/device --out "$ARK32_DIR" > /dev/null) \
        || { echo "esc_sitl: could not build the device archive in $CONF" >&2; exit 1; }
fi
ARK32=(node "$ARK32_DIR/ark32-cli.mjs")
[ -f "$ARK32_DIR/ark32-cli.mjs" ] || { echo "esc_sitl: no ark32-cli.mjs in $ARK32_DIR" >&2; exit 1; }
WS_MODULE="$CONF/node_modules/ws"

echo "==> harness up with $ARK32_DIR"
ARK32_DIR="$ARK32_DIR" bash "$ROOT/test/run.sh" up > /dev/null || { echo "esc_sitl: harness did not start" >&2; exit 1; }
for _ in $(seq 120); do
    curl -sf "$BASE/ark32-configurator/api/health" > /dev/null && break
    sleep 1
done

echo
echo "Served"
curl -sf "$BASE/ark32-configurator/api/health" > /dev/null && pass 'ark32-cli serve answers through nginx at /ark32-configurator/' || fail 'no /ark32-configurator/api/health through nginx'
curl -sf "$BASE/ark32-configurator/" | grep -q '/ark32-configurator/_nuxt/' && pass 'the device UI loads from /ark32-configurator/' || fail 'the /ark32-configurator/ page is not the device UI'
[ "$(curl -s -o /dev/null -w '%{redirect_url}' "$BASE/ark32-configurator")" = "$BASE/ark32-configurator/" ] && pass '/ark32-configurator redirects to /ark32-configurator/' || fail '/ark32-configurator does not redirect'
[ "$(router)" = active ] && pass 'mavlink-router starts out active' || fail "mavlink-router starts out $(router)"

echo
echo "A browser session holds the port"
node -e "
const WebSocket = require('$WS_MODULE');
const ws = new WebSocket('$BRIDGE?baud=115200', { headers: { Origin: '$BASE' } });
ws.on('message', (d, binary) => { if (!binary) console.log(String(d)); });
setTimeout(() => ws.terminate(), 6000);
" > $WORK/hold.log 2>&1 &
HOLDER=$!
sleep 2
grep -q '"type":"open"' $WORK/hold.log && pass 'the bridge opened the simulated FC port' || fail "the bridge did not open: $(cat $WORK/hold.log)"
[ "$(router)" = inactive ] && pass 'mavlink-router is stopped during the session' || fail "mavlink-router is $(router) during the session"
[ "$(masked)" = True ] && pass 'and masked' || fail 'mavlink-router is not masked during the session'
docker exec "$APP" systemctl start mavlink-router > /dev/null 2>&1 && fail 'the Services page could start mavlink-router under the session' || pass 'starting mavlink-router is refused while masked'
printf 'x' > $WORK/fw.px4
CODE=$(curl -s -o $WORK/flash.json -w '%{http_code}' -F "firmware=@$WORK/fw.px4" "$BASE/api/autopilot/firmware-upload")
[ "$CODE" = 409 ] && grep -q 'ESC configurator' $WORK/flash.json && pass 'a firmware flash is refused during the session' || fail "firmware upload answered $CODE: $(cat $WORK/flash.json)"
OUT=$("${ARK32[@]}" -p "$BRIDGE" info 2>&1)
echo "$OUT" | grep -q 'another client' && pass 'a second client is refused' || fail "a second client was not refused: $OUT"
wait "$HOLDER"

echo
echo "The claim outlives the socket, then lets go"
sleep 1
bridge | grep -q '"releaseAt":[0-9]' && pass 'a grace period starts when the browser goes' || fail "no grace period: $(bridge)"
[ "$(router)" = inactive ] && pass 'mavlink-router stays stopped through it (a PX4 reboot)' || fail 'mavlink-router came back at once'
for _ in $(seq 15); do [ "$(router)" = active ] && break; sleep 1; done
[ "$(router)" = active ] && pass 'mavlink-router is back after the grace period' || fail "mavlink-router is $(router) after the grace period"
[ "$(masked)" = False ] && pass 'and unmasked' || fail 'mavlink-router is still masked'
CODE=$(curl -s -o $WORK/flash.json -w '%{http_code}' -F "firmware=@$WORK/fw.px4" "$BASE/api/autopilot/firmware-upload")
[ "$CODE" = 200 ] && pass 'a firmware upload is accepted again' || fail "firmware upload after the session answered $CODE: $(cat $WORK/flash.json)"

echo
echo "The CLI over the bridge, through nginx"
OUT=$("${ARK32[@]}" -p "$BRIDGE" enumerate 2>&1)
RC=$?
[ "$RC" -eq 0 ] && [ "$(echo "$OUT" | grep -c ' ok ')" -eq 4 ] && pass 'enumerate finds 4 ESCs on the simulated ArduPilot FC' || fail "enumerate exited $RC: $OUT"
[ "$(router)" = active ] && pass 'the CLI gave the port back at once' || fail "mavlink-router is $(router) right after the CLI finished"
START=$SECONDS
OUT=$("${ARK32[@]}" -p "$BRIDGE" flash --esc 1 --hex "$CONF/packages/ark32-cli/fixtures/firmware.hex" 2>&1)
RC=$?
[ "$RC" -eq 0 ] && pass "flash ESC 1 over the bridge ($((SECONDS - START)) s)" || fail "flash exited $RC: $(echo "$OUT" | tail -5)"

echo
echo "Refusals"
docker exec "$APP" touch /run/ark-os-test/armed
sleep 2
OUT=$("${ARK32[@]}" -p "$BRIDGE" info 2>&1)
echo "$OUT" | grep -q 'armed' && pass 'an armed vehicle is refused' || fail "an armed vehicle was not refused: $OUT"
[ "$(router)" = active ] && pass 'and mavlink-router was left alone' || fail 'the refused claim stopped mavlink-router'
docker exec "$APP" test -e /run/esc-configurator/claimed && fail 'the refused claim left its marker, which blocks firmware flashes' || pass 'and left no marker to block a firmware flash'
docker exec "$APP" rm -f /run/ark-os-test/armed
sleep 2
node -e "
const WebSocket = require('$WS_MODULE');
const ws = new WebSocket('$BRIDGE?baud=115200', { headers: { Origin: 'http://evil.example' } });
ws.on('unexpected-response', (req, res) => { console.log(res.statusCode); process.exit(0); });
ws.on('open', () => { console.log('open'); process.exit(0); });
ws.on('error', () => {});
" > $WORK/origin.log 2>&1
[ "$(cat $WORK/origin.log)" = 403 ] && pass 'a page on another origin is refused' || fail "cross-origin socket got: $(cat $WORK/origin.log)"

echo
echo "The ESCs page in Chrome, through ARK-OS's iframe"
if (cd "$CONF" && E2E_BASE_URL="$BASE/ark32-configurator/" E2E_FRAME_PAGE="$BASE/esc-page" yarn test:e2e > $WORK/e2e.log 2>&1); then
    pass "$(grep -E '[0-9]+ passed' $WORK/e2e.log | tr -s ' ')"
else
    fail 'the browser tests failed:'
    tail -30 $WORK/e2e.log | sed 's/^/          /'
fi

echo
[ "$FAIL" -eq 0 ] || { echo "esc_sitl: FAILED"; exit 1; }
echo "esc_sitl: all clear"
