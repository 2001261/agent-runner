#!/usr/bin/env bash
# Desktop Handoff 真机验收任务：长驻保持桌面会话，供人工经 relay WS 桥接管操作。
# 不输出任何会话地址、ticket 或令牌。
set -uo pipefail
seconds="${GHA_DEMO_HOLD_SECONDS:-1800}"
mkdir -p "$GHA_OUTPUT_DIR" "$GHA_TASK_DIR/state"
echo "desktop handoff test: ${seconds}s（不输出任何会话地址或令牌）"
for ((i=0; i<seconds; i+=5)); do
  printf '{"iteration":%d,"total_seconds":%d,"status":"running"}\n' "$i" "$seconds" \
    > "$GHA_TASK_DIR/state/progress.json.tmp"
  mv "$GHA_TASK_DIR/state/progress.json.tmp" "$GHA_TASK_DIR/state/progress.json"
  sleep 5
done
printf '{"iteration":%d,"total_seconds":%d,"status":"completed"}\n' "$seconds" "$seconds" \
  > "$GHA_TASK_DIR/state/progress.json"
printf 'desktop_handoff=ok\n' > "$GHA_OUTPUT_DIR/_outputs.env"