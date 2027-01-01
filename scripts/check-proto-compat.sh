#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verifies protobuf lint (when `buf` is installed) and wire backwards-compatibility against a
# baseline git ref (default: v0.2.0) using pure `protoc` + Python3 FileDescriptorSet checks.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BASELINE_REF="v0.2.0"
ALLOW_MISSING_BASELINE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --allow-missing-baseline)
      ALLOW_MISSING_BASELINE=1
      shift
      ;;
    -*)
      echo "ERROR: unknown flag '$1'" >&2
      exit 2
      ;;
    *)
      BASELINE_REF="$1"
      shift
      ;;
  esac
done

cd "$REPO_ROOT"

if ! command -v protoc >/dev/null 2>&1; then
  echo "ERROR: protoc not found on PATH" >&2
  exit 1
fi

HAS_BASELINE=0
if git rev-parse --verify "${BASELINE_REF}^{commit}" >/dev/null 2>&1; then
  HAS_BASELINE=1
elif [[ "$ALLOW_MISSING_BASELINE" -eq 0 ]]; then
  echo "ERROR: baseline git ref '${BASELINE_REF}' not found" >&2
  exit 1
fi

if command -v buf >/dev/null 2>&1; then
  echo "==> Running buf lint"
  buf lint
  if [[ "$HAS_BASELINE" -eq 1 ]]; then
    echo "==> Running buf breaking against ${BASELINE_REF}"
    if git cat-file -e "${BASELINE_REF}:buf.yaml" 2>/dev/null; then
      buf breaking --against ".git#ref=${BASELINE_REF}"
    else
      buf breaking --against ".git#ref=${BASELINE_REF},subdir=proto"
    fi
  else
    echo "[info] baseline ref '${BASELINE_REF}' not present in checkout; skipped buf breaking"
  fi
else
  echo "[info] buf not installed; running protoc FileDescriptorSet check"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

shopt -s globstar nullglob
new_protos=(proto/**/*.proto)
if [[ "${#new_protos[@]}" -eq 0 ]]; then
  echo "ERROR: missing .proto files in current tree" >&2
  exit 1
fi

protoc -Iproto --include_imports --descriptor_set_out="${TMP_DIR}/new.pb" "${new_protos[@]}"

if [[ "$HAS_BASELINE" -eq 0 ]]; then
  echo "PASS: compiled ${#new_protos[@]} proto file(s) with protoc (baseline '${BASELINE_REF}' absent in shallow checkout)."
  exit 0
fi

OLD_DIR="${TMP_DIR}/old"
mkdir -p "$OLD_DIR"
git archive "$BASELINE_REF" proto | tar -x -C "$OLD_DIR"

old_protos=("${OLD_DIR}"/proto/**/*.proto)
if [[ "${#old_protos[@]}" -eq 0 ]]; then
  echo "ERROR: missing .proto files in baseline tree" >&2
  exit 1
fi

protoc -I"${OLD_DIR}/proto" --include_imports --descriptor_set_out="${TMP_DIR}/old.pb" "${old_protos[@]}"

python3 - "${TMP_DIR}/old.pb" "${TMP_DIR}/new.pb" <<'PY'
import sys

def read_varint(buf, pos):
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7

def iter_fields(buf):
    pos = 0
    end = len(buf)
    while pos < end:
        tag, pos = read_varint(buf, pos)
        field_no = tag >> 3
        wire = tag & 0x07
        if wire == 0:
            val, pos = read_varint(buf, pos)
            yield field_no, wire, val
        elif wire == 1:
            yield field_no, wire, buf[pos:pos + 8]
            pos += 8
        elif wire == 2:
            ln, pos = read_varint(buf, pos)
            yield field_no, wire, buf[pos:pos + ln]
            pos += ln
        elif wire == 5:
            yield field_no, wire, buf[pos:pos + 4]
            pos += 4
        else:
            raise ValueError(f"unsupported wire type {wire}")

def parse_enum(buf, prefix):
    name = ""
    values = {}
    for fn, _, val in iter_fields(buf):
        if fn == 1:
            name = val.decode("utf-8")
        elif fn == 2:
            ev_name, ev_num = "", None
            for efn, _, eval_ in iter_fields(val):
                if efn == 1:
                    ev_name = eval_.decode("utf-8")
                elif efn == 2:
                    ev_num = eval_
            if ev_num is not None:
                values[ev_name] = ev_num
    fqn = f"{prefix}.{name}" if prefix else name
    return fqn, values

def parse_msg(buf, prefix, msgs, enums):
    name = ""
    fields = {}
    nested_msgs = []
    nested_enums = []
    for fn, _, val in iter_fields(buf):
        if fn == 1:
            name = val.decode("utf-8")
        elif fn == 2:
            f_name, f_num, f_label, f_type, f_tname = "", None, None, None, ""
            for ffn, _, fval in iter_fields(val):
                if ffn == 1:
                    f_name = fval.decode("utf-8")
                elif ffn == 3:
                    f_num = fval
                elif ffn == 4:
                    f_label = fval
                elif ffn == 5:
                    f_type = fval
                elif ffn == 6:
                    f_tname = fval.decode("utf-8")
            if f_num is not None:
                fields[f_num] = (f_name, f_label, f_type, f_tname)
        elif fn == 3:
            nested_msgs.append(val)
        elif fn == 4:
            nested_enums.append(val)
    fqn = f"{prefix}.{name}" if prefix else name
    msgs[fqn] = fields
    for nb in nested_msgs:
        parse_msg(nb, fqn, msgs, enums)
    for eb in nested_enums:
        en_name, en_vals = parse_enum(eb, fqn)
        enums[en_name] = en_vals

def parse_service(buf, prefix):
    name = ""
    methods = {}
    for fn, _, val in iter_fields(buf):
        if fn == 1:
            name = val.decode("utf-8")
        elif fn == 2:
            m_name, m_in, m_out, m_cs, m_ss = "", "", "", 0, 0
            for mfn, _, mval in iter_fields(val):
                if mfn == 1:
                    m_name = mval.decode("utf-8")
                elif mfn == 2:
                    m_in = mval.decode("utf-8")
                elif mfn == 3:
                    m_out = mval.decode("utf-8")
                elif mfn == 5:
                    m_cs = mval
                elif mfn == 6:
                    m_ss = mval
            methods[m_name] = (m_in, m_out, bool(m_cs), bool(m_ss))
    fqn = f"{prefix}.{name}" if prefix else name
    return fqn, methods

def parse_fds(path):
    with open(path, "rb") as fh:
        raw = fh.read()
    msgs, enums, services = {}, {}, {}
    for fn, _, fbuf in iter_fields(raw):
        if fn != 1:
            continue
        pkg = ""
        fname = ""
        for pfn, _, pval in iter_fields(fbuf):
            if pfn == 1:
                fname = pval.decode("utf-8")
            elif pfn == 2:
                pkg = pval.decode("utf-8")
        if not fname.startswith("ibitus/"):
            continue
        for pfn, _, pval in iter_fields(fbuf):
            if pfn == 4:
                parse_msg(pval, pkg, msgs, enums)
            elif pfn == 5:
                en_name, en_vals = parse_enum(pval, pkg)
                enums[en_name] = en_vals
            elif pfn == 6:
                svc_name, methods = parse_service(pval, pkg)
                services[svc_name] = methods
    return msgs, enums, services

old_msgs, old_enums, old_svcs = parse_fds(sys.argv[1])
new_msgs, new_enums, new_svcs = parse_fds(sys.argv[2])
errors = []

for msg, fields in sorted(old_msgs.items()):
    if msg not in new_msgs:
        errors.append(f"removed message: {msg}")
        continue
    for fnum, sig in sorted(fields.items()):
        if fnum not in new_msgs[msg]:
            errors.append(f"removed field: {msg}#{fnum} ({sig[0]})")
        elif new_msgs[msg][fnum] != sig:
            errors.append(f"changed field: {msg}#{fnum} old={sig} new={new_msgs[msg][fnum]}")

for enum_name, vals in sorted(old_enums.items()):
    if enum_name not in new_enums:
        errors.append(f"removed enum: {enum_name}")
        continue
    for vname, vnum in sorted(vals.items()):
        if new_enums[enum_name].get(vname) != vnum:
            errors.append(f"removed/changed enum value: {enum_name}.{vname} old={vnum} new={new_enums[enum_name].get(vname)}")

for svc, methods in sorted(old_svcs.items()):
    if svc not in new_svcs:
        errors.append(f"removed service: {svc}")
        continue
    for mname, sig in sorted(methods.items()):
        if mname not in new_svcs[svc]:
            errors.append(f"removed RPC: {svc}.{mname}")
        elif new_svcs[svc][mname] != sig:
            errors.append(f"changed RPC: {svc}.{mname} old={sig} new={new_svcs[svc][mname]}")

if errors:
    print("ERROR: protobuf wire-compatibility regressions detected:", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    raise SystemExit(1)

print(
    f"PASS: ibitus proto wire-compatibility OK "
    f"(messages={len(old_msgs)}->{len(new_msgs)}, enums={len(old_enums)}->{len(new_enums)}, services={len(old_svcs)}->{len(new_svcs)})"
)
PY
