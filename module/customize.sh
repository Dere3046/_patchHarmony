#!/system/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2026 dere3046

SKIPUNZIP=1

DATA=${DATA:-/data/adb/phdroid}

command -v ui_print >/dev/null || ui_print() { echo "$1"; }
command -v abort >/dev/null || abort() { ui_print "$1"; exit 1; }

require_arm64() {
    [ "$ARCH" = arm64 ] || [ "$(uname -m)" = aarch64 ] || abort "! arm64 only"
}

detect_ver() {
    printf '%s' "$(uname -r)" | sed -n 's/^\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p'
}

detect_kmi() {
    local release ver tag
    release=$(uname -r)
    ver=$(printf '%s' "$release" | sed -n 's/^\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')
    tag=$(printf '%s' "$release" | sed -n 's/.*\(android[0-9][0-9]*\).*/\1/p')
    [ -n "$ver" ] && [ -n "$tag" ] && echo "$tag-$ver"
}

unpack_static() {
    unzip -o "$ZIPFILE" module.prop config.conf service.sh uninstall.sh \
        -d "$MODPATH" >&2 || abort "! unpack failed"
    if unzip -l "$ZIPFILE" 'webroot/*' >/dev/null 2>&1; then
        unzip -o "$ZIPFILE" 'webroot/*' -d "$MODPATH" >&2 || abort "! unpack webroot failed"
    fi
}

unpack_build() {
    local kmi=$1
    local ver=$2
    local d count=0 kmis=""

    mkdir -p "$MODPATH/bin"
    if [ -n "$kmi" ]; then
        unzip -o "$ZIPFILE" "bin/$kmi/*" -d "$MODPATH" >&2 || abort "! unpack $kmi failed"
        [ -d "$MODPATH/bin/$kmi" ] || abort "! no build for $kmi"
        return 0
    fi

    [ -n "$ver" ] || abort "! cannot detect KMI from $(uname -r)"
    unzip -o "$ZIPFILE" "bin/*-$ver/*" -d "$MODPATH" >&2 || abort "! no build matching *-$ver"
    for d in "$MODPATH"/bin/*-"$ver"; do
        [ -d "$d" ] || continue
        count=$((count + 1))
        kmis="${kmis:+$kmis }${d##*/}"
    done
    [ "$count" -gt 0 ] || abort "! no build for kernel $ver"
    if [ "$count" -gt 1 ]; then
        ui_print "- multiple KMIs for $ver: $kmis (select in WebUI)"
    else
        ui_print "- fallback KMI matched: $kmis"
    fi
}

unpacked_kmis() {
    local d out=""
    for d in "$MODPATH"/bin/*; do
        [ -d "$d" ] || continue
        out="${out:+$out }${d##*/}"
    done
    printf '%s\n' "$out"
}

detect_modules() {
    local dir=$1
    local mods=""
    local f name

    for name in droid_lkm droid_lkm_vendor droid_lkm_misc droid_lkm_xt droid_lkm_devtmpfs droid_lkm_userns; do
        [ -f "$dir/$name.ko" ] && mods="${mods:+$mods }$name"
    done
    for f in "$dir"/*.ko; do
        [ -f "$f" ] || continue
        name=${f##*/}
        name=${name%.ko}
        case " $mods " in *" $name "*) continue ;; esac
        mods="${mods:+$mods }$name"
    done
    printf '%s\n' "$mods"
}

conf_get() {
    sed -n "s/^$1=//p" "$2" 2>/dev/null | tr -d '\r' | tail -n 1
}

has_modules() {
    [ -f "$1" ] && [ -n "$(conf_get modules "$1" | tr -d ' \t')" ]
}

append_module_to_conf() {
    local mod=$1
    local f=$2
    local cur line n=0 last=0 tmp="$f.tmp"

    cur=$(conf_get modules "$f" | sed 's/[[:space:]]*$//')
    case " $cur " in *" $mod "*) return 0 ;; esac

    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        case "$line" in
            modules=*) last=$n ;;
        esac
    done < "$f"
    [ "$last" -gt 0 ] || return 1

    n=0
    : > "$tmp" || return 1
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        if [ "$n" -eq "$last" ]; then
            printf 'modules=%s %s\n' "$cur" "$mod" >> "$tmp"
        else
            printf '%s\n' "$line" >> "$tmp"
        fi
    done < "$f"
    mv -f "$tmp" "$f" && chmod 0644 "$f"
}

param_tok_val() {
    local params=$1
    local key=$2
    local tok val=""
    for tok in $params; do
        case "$tok" in
            "$key") val=1 ;;
            "$key"=*) val=${tok#*=} ;;
        esac
    done
    printf '%s\n' "$val"
}

is_param_disabled() {
    case "$1" in
        0|n|N|false|FALSE|False|off|OFF|Off) return 0 ;;
        *) return 1 ;;
    esac
}

conf_replace_key() {
    local key=$1
    local val=$2
    local f=$3
    local line n=0 last=0 tmp="$f.tmp"

    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        case "$line" in
            "$key"=*) last=$n ;;
        esac
    done < "$f"

    n=0
    : > "$tmp" || return 1
    while IFS= read -r line || [ -n "$line" ]; do
        n=$((n + 1))
        if [ "$last" -gt 0 ] && [ "$n" -eq "$last" ]; then
            printf '%s=%s\n' "$key" "$val" >> "$tmp"
        else
            printf '%s\n' "$line" >> "$tmp"
        fi
    done < "$f"
    if [ "$last" -eq 0 ]; then
        printf '%s=%s\n' "$key" "$val" >> "$tmp"
    fi
    mv -f "$tmp" "$f" && chmod 0644 "$f"
}

migrate_standalone_misc_params() {
    local mods=$1
    local cfg=$2
    local misc_params out="" tok key changed=0
    local drop_xt=0 drop_devtmpfs=0 drop_userns=0 cap_val userns_params

    case " $mods " in *" droid_lkm_xt "*) drop_xt=1 ;; esac
    case " $mods " in *" droid_lkm_devtmpfs "*) drop_devtmpfs=1 ;; esac
    case " $mods " in *" droid_lkm_userns "*) drop_userns=1 ;; esac
    [ "$drop_xt" -eq 1 ] || [ "$drop_devtmpfs" -eq 1 ] || [ "$drop_userns" -eq 1 ] || return 0

    misc_params=$(conf_get droid_lkm_misc "$cfg")
    [ -n "$misc_params" ] || return 0

    if [ "$drop_userns" -eq 1 ]; then
        cap_val=$(param_tok_val "$misc_params" captrace)
        if [ -n "$cap_val" ]; then
            userns_params=$(conf_get droid_lkm_userns "$cfg")
            if [ -z "$(param_tok_val "$userns_params" captrace)" ]; then
                conf_replace_key droid_lkm_userns "${userns_params:+$userns_params }captrace=$cap_val" "$cfg" || true
            fi
        fi
    fi

    for tok in $misc_params; do
        key=${tok%%=*}
        if [ "$drop_xt" -eq 1 ] && [ "$key" = "xt" ]; then
            changed=1
            continue
        fi
        if [ "$drop_devtmpfs" -eq 1 ] && [ "$key" = "devtmpfs" ]; then
            changed=1
            continue
        fi
        if [ "$drop_userns" -eq 1 ] && { [ "$key" = "userns" ] || [ "$key" = "captrace" ]; }; then
            changed=1
            continue
        fi
        out="${out:+$out }$tok"
    done
    [ "$changed" -eq 1 ] && conf_replace_key droid_lkm_misc "$out" "$cfg" || true
}

seed_optional_modules() {
    local mods=$1
    local cfg=$2
    local marker="$DATA/.seeded_mods"
    local seeded="" m cur misc_params feat_key val want

    [ -f "$marker" ] && seeded=$(tr -d '\r\n' < "$marker" 2>/dev/null)
    cur=$(conf_get modules "$cfg")
    misc_params=$(conf_get droid_lkm_misc "$cfg")

    for m in $mods; do
        [ "$m" = "droid_lkm" ] && continue
        case " $seeded " in *" $m "*) continue ;; esac
        want=0
        case "$m" in
            droid_lkm_misc)
                case " $cur " in *" droid_lkm "*) want=1 ;; esac
                ;;
            droid_lkm_xt|droid_lkm_devtmpfs|droid_lkm_userns)
                feat_key=${m#droid_lkm_}
                val=$(param_tok_val "$misc_params" "$feat_key")
                if ! is_param_disabled "$val"; then
                    case " $cur " in
                        *" droid_lkm_misc "*)
                            if [ "$m" = "droid_lkm_userns" ]; then
                                case " $cur " in *" droid_lkm "*) want=1 ;; esac
                            else
                                want=1
                            fi
                            ;;
                    esac
                fi
                ;;
        esac
        if [ "$want" -eq 1 ]; then
            case " $cur " in
                *" $m "*) ;;
                *)
                    if append_module_to_conf "$m" "$cfg"; then
                        cur="$cur $m"
                        ui_print "- enabled $m in $cfg (upgrade migration)"
                    else
                        continue
                    fi
                    ;;
            esac
        fi
        seeded="${seeded:+$seeded }$m"
    done

    migrate_standalone_misc_params "$mods" "$cfg"

    if [ -n "$seeded" ]; then
        printf '%s\n' "$seeded" > "$marker" && chmod 0644 "$marker"
    fi
}

normalize_pid_impl() {
    local bad=$1
    local f=$2
    [ -f "$f" ] || return 0
    if grep -q "pid_impl=$bad" "$f" 2>/dev/null; then
        sed "s/[[:space:]]*pid_impl=$bad//g; s/droid_lkm=[[:space:]]*\$/droid_lkm=/g" \
            "$f" > "$f.tmp" && mv -f "$f.tmp" "$f" && chmod 0644 "$f"
    fi
}

# @@PHDROID_CUSTOMIZE_VARIANTS@@

seed_data() {
    local kmis first_kmi mods
    kmis=$(unpacked_kmis)
    first_kmi=${kmis%% *}
    [ -n "$first_kmi" ] || abort "! no KMI unpacked"

    mods=$(detect_modules "$MODPATH/bin/$first_kmi")
    [ -n "$mods" ] || abort "! no .ko for $first_kmi"

    if ! has_modules "$MODPATH/config.conf"; then
        printf 'modules=%s\n' "$mods" > "$MODPATH/config.conf"
    fi

    if [ "$kmis" != "$first_kmi" ]; then
        ui_print "- multi-KMI ready ($kmis): confirm version in WebUI before load"
    fi

    mkdir -p "$DATA"
    if ! has_modules "$DATA/config.conf"; then
        cp -f "$MODPATH/config.conf" "$DATA/config.conf"
        chmod 0644 "$DATA/config.conf"
    fi
    seed_optional_modules "$mods" "$DATA/config.conf"
    seed_variant_fixup "$DATA/config.conf"
    rm -f "$DATA/blocked" "$DATA/insmod"
}

chmod_module() {
    chmod 0755 "$MODPATH" "$MODPATH/bin" "$MODPATH"/*.sh
    chmod 0644 "$MODPATH"/module.prop "$MODPATH"/config.conf
    find "$MODPATH"/bin -name '*.ko' -exec chmod 0644 {} \;
    find "$MODPATH"/bin -name manifest.json -exec chmod 0644 {} \;
    if [ -d "$MODPATH/webroot" ]; then
        find "$MODPATH/webroot" -type d -exec chmod 0755 {} \;
        find "$MODPATH/webroot" -type f -exec chmod 0644 {} \;
    fi
}

main() {
    local kmi ver kmis first_kmi
    require_arm64
    unpack_static

    kmi=$(detect_kmi)
    ver=$(detect_ver)
    unpack_build "$kmi" "$ver"

    seed_data
    chmod_module
    kmis=$(unpacked_kmis)
    first_kmi=${kmis%% *}
    ui_print "- payload ($kmis): $(ls "$MODPATH/bin/$first_kmi" | tr '\n' ' ')"
    ui_print "- config modules: $(conf_get modules "$DATA/config.conf")"
}

main
