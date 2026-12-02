#!/usr/bin/env bash
# Kiểm tra VM đã sẵn sàng chạy agent chưa (giai đoạn 1 của Trần Bảo, bảng phân công v3).
# Chỉ ĐỌC trạng thái, không cài hay sửa gì. Không in giá trị API key.
#
#   cd ~/PTMD && source .venv/bin/activate && bash scripts/vm_check.sh
#
# Mã thoát = số mục FAIL (0 là đủ).

cd "$(dirname "$0")/.." || exit 1
FAIL=0; WARN=0
ok()   { printf '  \e[32mOK\e[0m    %s\n' "$*"; }
warn() { printf '  \e[33mWARN\e[0m  %s\n' "$*"; WARN=$((WARN+1)); }
fail() { printf '  \e[31mFAIL\e[0m  %s\n' "$*"; FAIL=$((FAIL+1)); }
PY=${PYTHON:-python3}

echo "== Python"
ver=$($PY -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null)
if $PY -c 'import sys;sys.exit(sys.version_info<(3,12))' 2>/dev/null; then ok "python $ver"; else fail "cần Python >= 3.12 (đang là ${ver:-không có})"; fi
if [ -n "$VIRTUAL_ENV" ]; then ok "đang trong venv: $VIRTUAL_ENV"; else warn "chưa activate venv (source .venv/bin/activate)"; fi
for m in yaml requests dotenv psutil sklearn joblib yara ppdeep tlsh pytest; do
  if $PY -c "import $m" 2>/dev/null; then ok "import $m"; else fail "thiếu thư viện $m (pip install -r requirements.txt)"; fi
done

echo "== Lệnh ngoài"
for c in guarddog semgrep ollama zip git; do
  if command -v "$c" >/dev/null 2>&1; then ok "$c"; else fail "không có lệnh $c"; fi
done

echo "== Ollama"
host=${OLLAMA_HOST:-http://127.0.0.1:11434}
if curl -fsS "$host/api/tags" -o /tmp/.ollama_tags.json 2>/dev/null; then
  ok "API Ollama trả lời ở $host"
  for mdl in qwen2.5:3b qwen2.5:7b; do
    if grep -q "\"$mdl\"" /tmp/.ollama_tags.json; then ok "có mô hình $mdl"; else warn "chưa pull $mdl (ollama pull $mdl)"; fi
  done
else
  fail "không gọi được Ollama ở $host (systemctl start ollama?)"
fi

echo "== An toàn"
if [ "$CMP198_SANDBOX" = "1" ]; then ok "CMP198_SANDBOX=1"; else fail "chưa đặt CMP198_SANDBOX=1 (thêm vào ~/.bashrc)"; fi
if [ -f .env ]; then
  ok ".env có tồn tại"
  for k in VT_API_KEY OTX_API_KEY; do
    if grep -Eq "^$k=.+" .env; then ok "$k đã điền"; else warn "$k còn trống trong .env"; fi
  done
  if git check-ignore -q .env; then ok ".env bị .gitignore chặn"; else fail ".env KHÔNG bị .gitignore chặn"; fi
else
  warn "chưa có .env (cp .env.example .env)"
fi
if [ -n "$(git ls-files data/malicious data/injection | grep -v .gitkeep)" ]; then
  fail "có file mẫu độc đang được git theo dõi!"
else
  ok "git không theo dõi file nào trong data/malicious, data/injection"
fi

echo "== Tài nguyên"
free_gb=$(df -BG --output=avail / | tail -1 | tr -dc '0-9')
if [ "${free_gb:-0}" -ge 15 ]; then ok "ổ / còn ${free_gb}G"; else warn "ổ / chỉ còn ${free_gb}G (nên >= 15G)"; fi
ram_gb=$(awk '/MemTotal/{printf "%.1f",$2/1048576}' /proc/meminfo)
swap_gb=$(awk '/SwapTotal/{printf "%.1f",$2/1048576}' /proc/meminfo)
if awk "BEGIN{exit !($ram_gb >= 10)}"; then
  ok "RAM ${ram_gb}G (thoải mái cho qwen2.5:7b)"
elif awk "BEGIN{exit !($ram_gb >= 7)}"; then
  warn "RAM ${ram_gb}G: qwen2.5:7b chạy được nhưng sát (~5,5G cho mô hình), đóng bớt app; xem stats.llm_ram_mb và swap khi chạy"
else
  warn "RAM ${ram_gb}G: chỉ nên dùng qwen2.5:3b"
fi
if awk "BEGIN{exit !($swap_gb > 0)}"; then ok "swap ${swap_gb}G"; else warn "không có swap"; fi
echo "  CPU: $(nproc) nhân"

echo "== Dữ liệu"
for d in malicious benign injection ground_truth; do
  n=$(find "data/$d" -mindepth 1 -maxdepth 1 ! -name '.gitkeep' 2>/dev/null | wc -l)
  echo "  data/$d: $n mục"
done
[ -f data/fuzzy_index.json ] && ok "đã có data/fuzzy_index.json" || warn "chưa dựng chỉ mục fuzzy (python -m tools.fuzzy build)"
[ -f ml/model.joblib ] && ok "đã có ml/model.joblib" || warn "chưa huấn luyện ml_classify (python -m ml.train)"

echo "== Git"
echo "  user.name = $(git config user.name)"

echo
echo "Tổng: $FAIL FAIL, $WARN WARN"
exit "$FAIL"
