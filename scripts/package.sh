#!/usr/bin/env bash
# 打包：生成两个发布包
#   dist/zijianguan-<版本>.zip           不含凭证（可分享/归档）
#   dist/zijianguan-<版本>-含凭证.zip     含 config/secrets.yaml（权限 600，仅限受控传递）
# 选项（环境变量）：WITH_DATA=1 在"含凭证"包中带上当前运行数据（data/app.db 任务与研判记录、config/catalog.yaml、recipes/custom/）；
#                   WITH_WHEELHOUSE=1 带上 wheelhouse/（离线安装）；WITH_EXPERIMENTS=1 带上 experiments/
set -euo pipefail
cd "$(dirname "$0")/.."
VER="${VER:-$(date +%Y%m%d)}"
NAME="zijianguan-$VER"
STAGE="$(mktemp -d)/$NAME"
mkdir -p "$STAGE" dist

EXCLUDES=(--exclude '.venv' --exclude '__pycache__' --exclude '*.pyc' --exclude '.DS_Store' --exclude 'dist'
          --exclude 'data/app.db*' --exclude 'config/secrets.yaml' --exclude 'config/catalog.yaml' --exclude 'recipes/custom/*')
[ "${WITH_WHEELHOUSE:-0}" = 1 ] || EXCLUDES+=(--exclude 'wheelhouse')
[ "${WITH_EXPERIMENTS:-0}" = 1 ] || EXCLUDES+=(--exclude 'experiments')
rsync -a "${EXCLUDES[@]}" ./ "$STAGE/"
mkdir -p "$STAGE/recipes/custom"

# 发布前自检：包内不得出现任何密钥字样（凭证文件稍后单独加入"含凭证"包）
if grep -rIlE 'sk-[A-Za-z0-9_-]{16,}' "$STAGE" >/dev/null 2>&1; then
  echo "[中止] 不含凭证的包中发现疑似密钥："; grep -rIlE 'sk-[A-Za-z0-9_-]{16,}' "$STAGE"; exit 1
fi

OUT="$PWD/dist"
TMPZ="$(dirname "$STAGE")/out"; mkdir -p "$TMPZ"   # 先在临时目录生成，再覆盖到 dist/（避免向旧 zip 追加）
( cd "$(dirname "$STAGE")" && zip -qry "$TMPZ/$NAME.zip" "$NAME" ) && mv -f "$TMPZ/$NAME.zip" "$OUT/$NAME.zip"

if [ -f config/secrets.yaml ]; then
  install -m 600 config/secrets.yaml "$STAGE/config/secrets.yaml"
  if [ "${WITH_DATA:-0}" = 1 ]; then
    # 用 SQLite 在线备份拿一致快照（服务运行中也安全）
    [ -f data/app.db ] && sqlite3 data/app.db ".backup '$STAGE/data/app.db'"
    [ -f config/catalog.yaml ] && cp config/catalog.yaml "$STAGE/config/catalog.yaml"
    cp -R recipes/custom/. "$STAGE/recipes/custom/" 2>/dev/null || true
  fi
  umask 077
  ( cd "$(dirname "$STAGE")" && zip -qry "$TMPZ/$NAME-含凭证.zip" "$NAME" ) && mv -f "$TMPZ/$NAME-含凭证.zip" "$OUT/$NAME-含凭证.zip"
  chmod 600 "dist/$NAME-含凭证.zip"
fi
( cd dist && shasum -a 256 "$NAME".zip "$NAME"-含凭证.zip 2>/dev/null > "$NAME.sha256"; chmod 644 "$NAME.sha256" )
rm -rf "$(dirname "$STAGE")"
ls -l dist/"$NAME"*
