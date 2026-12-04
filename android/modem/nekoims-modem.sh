#!/system/bin/sh
# nekoims-modem: the IMS PDN and IMS AKA for a ModemManager-managed modem on
# Android, for radio HALs that don't provide them (GloDroid's mm-radio stubs
# setupDataCall and requestIccSimAuthentication). Everything goes through
# ModemManager (bearers over D-Bus, AT over its debug Command API); nothing
# talks QMI directly. Needs root and ModemManager started with --debug.
#
#   nekoims-modem.sh imsi
#   nekoims-modem.sh aka <isim|usim> <rand hex> <autn hex>
#       simcard-server JSON: {"res","ck","ik"} or {"auts"} or {"error"}
#   nekoims-modem.sh pdn-up [--apn ims] [--route]
#       key=value lines: iface, addr, prefix, mtu, gw, pcscf (one per line)
#       --route: source-routed table so plain root sockets reach the PDN
#       (testing without the app; the app registers the network instead)
#   nekoims-modem.sh pdn-down
#   nekoims-modem.sh ims-off
#       the modem's own IMS stack off (AT+QCFG="ims",2 on Quectel), and a
#       modem reset if it changed
#
# The modem's own IMS stack must be off, or it holds the IMS PDN and
# registers the same IMPI itself.

set -u
TABLE=1777
PRIO=9000

die() { echo "nekoims-modem: $*" >&2; exit 1; }

# AT command through ModemManager; prints the response body only.
at() {
	out=$(mmcli -m any --command="$1" 2>&1) || { echo "$out" >&2; return 1; }
	printf '%s\n' "$out" | sed -e "1s/^response: '//" -e "\$s/'\$//"
}

hexup() { echo "$1" | tr 'a-f' 'A-F'; }

# 27.007 +CGLA on a logical channel; CLA carries the channel number.
# Prints the response hex (data + SW).
cgla() {
	r=$(at "AT+CGLA=$1,${#2},\"$2\"") || return 1
	echo "$r" | sed -n 's/^+CGLA: [0-9]*,"\([0-9A-Fa-f]*\)".*/\1/p'
}

cla() {
	ch=$1
	if [ "$ch" -lt 4 ]; then printf '%02X' "$ch"
	else printf '%02X' $((0x40 + ch - 4)); fi
}

# Full AID of the first ISIM/USIM in EF_DIR (+CUAD), e.g. A0000000871004...
app_aid() {
	case $1 in
	isim) want=A0000000871004 ;;
	usim) want=A0000000871002 ;;
	*) return 1 ;;
	esac
	at "AT+CUAD" | tr -d '"\r\n ' | sed 's/+CUAD://' | tr ',' '\n' |
		sed 's/61\(..\)4F\(..\)/\n&/g' | while read -r rec; do
		case $rec in 61??4F??*) ;; *) continue ;; esac
		len=$(printf '%d' 0x$(echo "$rec" | cut -c7-8))
		aid=$(echo "$rec" | cut -c9-$((8 + len * 2)))
		case $aid in $want*) echo "$aid"; break ;; esac
	done
}

# TLV value at offset (in hex chars) of string: prints "<len> <value>"
tlv_at() {
	l=$(printf '%d' 0x$(echo "$1" | cut -c$(($2 + 1))-$(($2 + 2))))
	v=$(echo "$1" | cut -c$(($2 + 3))-$(($2 + 2 + l * 2)))
	echo "$l $v"
}

cmd_aka() {
	app=$1 rand=$(hexup "$2") autn=$(hexup "$3")
	[ ${#rand} = 32 ] && [ ${#autn} = 32 ] || {
		echo '{"error":"rand and autn must be 16 bytes"}'; return 1; }

	aid=$(app_aid "$app")
	if [ -z "$aid" ] && [ "$app" = isim ]; then
		app=usim aid=$(app_aid usim)  # no ISIM: IMS AKA on the USIM
	fi
	[ -n "$aid" ] || { echo '{"error":"no '"$app"' on the card"}'; return 1; }

	ch=$(at "AT+CCHO=\"$aid\"" | sed -n 's/^+CCHO: *\([0-9]*\).*/\1/p')
	[ -n "$ch" ] || { echo '{"error":"cannot open a logical channel"}'; return 1; }
	c=$(cla "$ch")

	# AUTHENTICATE, 3G context: P2 81, data 10|RAND 10|AUTN (TS 31.102 7.1)
	apdu="${c}88008122""10${rand}""10${autn}""00"
	r=$(cgla "$ch" "$apdu")
	sw=$(echo "$r" | tail -c 5)
	case $sw in
	61??) r=$(cgla "$ch" "${c}C00000$(echo "$sw" | cut -c3-4)") ;;
	esac
	at "AT+CCHC=$ch" >/dev/null 2>&1
	sw=$(echo "$r" | tail -c 5)
	data=$(echo "$r" | sed 's/....$//')

	case $sw in
	9000) ;;
	9862) echo '{"error":"MAC failure (AUTN rejected)"}'; return 1 ;;
	*) echo '{"error":"AUTHENTICATE SW '"$sw"'"}'; return 1 ;;
	esac

	case $data in
	DB*)
		set -- $(tlv_at "$data" 2); rl=$1 res=$2; o=$((4 + rl * 2))
		set -- $(tlv_at "$data" $o); ck=$2; o=$((o + 2 + $1 * 2))
		set -- $(tlv_at "$data" $o); ik=$2
		echo "{\"res\":\"$res\",\"ck\":\"$ck\",\"ik\":\"$ik\"}"
		;;
	DC*)
		set -- $(tlv_at "$data" 2); auts=$2
		echo "{\"res\":\"$auts\",\"ck\":null,\"ik\":null,\"auts\":\"$auts\"}"
		;;
	*) echo '{"error":"unexpected AUTHENTICATE response"}'; return 1 ;;
	esac
}

# A dotted 27.007 address (16 bytes for IPv6, 4 for IPv4) as text.
dotted_ip() {
	n=$(echo "$1" | tr '.' '\n' | wc -l)
	if [ "$n" -eq 4 ]; then echo "$1"; return; fi
	[ "$n" -eq 16 ] || return 1
	echo "$1" | tr '.' '\n' | while read -r b; do printf '%02x' "$b"; done |
		sed 's/\(....\)/\1:/g; s/:$//'
	echo
}

ims_bearer() {
	for b in $(mmcli -m any -K 2>/dev/null |
		sed -n 's|^modem.generic.bearers.value.*/Bearer/\([0-9]*\).*|\1|p'); do
		[ "$(bkey "$b" bearer.properties.apn)" = "$1" ] && { echo "$b"; return; }
	done
}

# One value of `mmcli -b <n> -K`, e.g. bearer.ipv6-config.address; "--" is
# mmcli's empty.
bkey() {
	v=$(mmcli -b "$1" -K 2>/dev/null | sed -n "s/^$2 *: *//p" | head -1)
	[ "$v" = "--" ] || echo "$v"
}

cmd_pdn_up() {
	apn=ims route=0
	while [ $# -gt 0 ]; do
		case $1 in
		--apn) apn=$2; shift ;;
		--route) route=1 ;;
		*) die "pdn-up: unknown option $1" ;;
		esac
		shift
	done

	# The modem's context for the APN: without it MM connects some other
	# one, which +CGCONTRDP (the P-CSCFs) doesn't report.
	cid=$(at "AT+CGDCONT?" | tr -d '\r' |
		sed -n "s/^+CGDCONT: *\([0-9]*\),\"[A-Z0-9]*\",\"$apn\".*/\1/p" | head -1)
	[ -n "$cid" ] || die "no PDP context for APN $apn (AT+CGDCONT)"

	b=$(ims_bearer "$apn")
	if [ -n "$b" ] && [ "$(bkey "$b" bearer.properties.profile-id)" != "$cid" ]; then
		mmcli -b "$b" --disconnect >/dev/null 2>&1
		mmcli -m any --delete-bearer="$b" >/dev/null 2>&1
		b=
	fi
	if [ -z "$b" ]; then
		mmcli -m any --create-bearer="apn=$apn,ip-type=ipv4v6,apn-type=ims,profile-id=$cid,multiplex=none" \
			>/dev/null || die "cannot create a bearer for $apn"
		b=$(ims_bearer "$apn")
	fi
	[ -n "$b" ] || die "no bearer for $apn"
	[ "$(bkey "$b" bearer.status.connected)" = yes ] ||
		mmcli -b "$b" --connect >/dev/null || die "cannot connect bearer $b"

	iface=$(bkey "$b" bearer.status.interface)
	fam=ipv6
	[ -n "$(bkey "$b" bearer.ipv6-config.address)" ] || fam=ipv4
	addr=$(bkey "$b" bearer.$fam-config.address)
	prefix=$(bkey "$b" bearer.$fam-config.prefix)
	mtu=$(bkey "$b" bearer.$fam-config.mtu)
	gw=$(bkey "$b" bearer.$fam-config.gateway)
	[ -n "$iface" ] && [ -n "$addr" ] || die "bearer $b has no address"

	ip link set "$iface" up
	[ -n "$mtu" ] && ip link set "$iface" mtu "$mtu"
	ip addr flush dev "$iface" scope global
	ip addr add "$addr/$prefix" dev "$iface" nodad 2>/dev/null ||
		ip addr add "$addr/$prefix" dev "$iface"

	if [ "$route" = 1 ]; then
		fam=-6; case $addr in *:*) ;; *) fam=-4 ;; esac
		ip $fam route replace default dev "$iface" table $TABLE
		ip $fam rule del prio $PRIO 2>/dev/null
		ip $fam rule add from "$addr" lookup $TABLE prio $PRIO
	fi

	echo "iface=$iface"
	echo "addr=$addr"
	echo "prefix=$prefix"
	echo "mtu=$mtu"
	echo "gw=$gw"
	echo "bearer=$b"
	# +CGCONTRDP: cid,bearer,apn,addr+mask,gw,dns1,dns2,pcscf1,pcscf2
	at "AT+CGCONTRDP=$cid" | grep '^+CGCONTRDP' |
		cut -d, -f8,9 | tr ',' '\n' | while read -r p; do
		[ -n "$p" ] && echo "pcscf=$(dotted_ip "$p")"
	done
}

cmd_pdn_down() {
	b=$(ims_bearer "${1:-ims}")
	[ -n "$b" ] || return 0
	iface=$(bkey "$b" bearer.status.interface)
	for fam in -6 -4; do
		ip $fam rule del prio $PRIO 2>/dev/null
		ip $fam route flush table $TABLE 2>/dev/null
	done
	[ -n "$iface" ] && ip addr flush dev "$iface" scope global
	mmcli -b "$b" --disconnect >/dev/null 2>&1
	mmcli -m any --delete-bearer="$b" >/dev/null 2>&1
}

cmd_ims_off() {
	cur=$(at 'AT+QCFG="ims"' | sed -n 's/.*"ims",\([0-9]\).*/\1/p')
	[ "$cur" = 2 ] && { echo "modem IMS already off"; return 0; }
	at 'AT+QCFG="ims",2' >/dev/null || die "AT+QCFG=\"ims\",2 failed"
	at 'AT+CFUN=1,1' >/dev/null
	# ModemManager has no udev here: it races the new device nodes after
	# the reset and gives up, so restart it once they exist again.
	sleep 15
	setprop ctl.restart modemmanager
	echo "modem IMS off, modem reset"
}

[ "$(id -u)" = 0 ] || die "needs root"
cmd=${1:-}; [ $# -gt 0 ] && shift
case $cmd in
imsi) mmcli -i any | sed -n 's/^ *| *imsi: //p' ;;
aka) [ $# = 3 ] || die "aka <isim|usim> <rand> <autn>"; cmd_aka "$@" ;;
pdn-up) cmd_pdn_up "$@" ;;
pdn-down) cmd_pdn_down "$@" ;;
ims-off) cmd_ims_off ;;
*) sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
