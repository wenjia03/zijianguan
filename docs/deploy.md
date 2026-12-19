# 部署手册

适用版本：MVP（资产属性判定 + 通联关系刻画）。系统为单进程 Web 服务（FastAPI），默认端口 8765。

## 1. 发布包

| 文件 | 内容 | 用途 |
|---|---|---|
| `zijianguan-<版本>.zip` | 代码、前端、配置模板、演示数据（合成）、文档 | 可分享、归档、内网部署 |
| `zijianguan-<版本>-含凭证.zip` | 同上 + `config/secrets.yaml`（DeepSeek 等 API Key） | **仅限受控传递**，解压即可直接使用外网 DeepSeek |
| `zijianguan-<版本>.sha256` | 两个包的 SHA-256 | 传输后校验：`shasum -a 256 -c zijianguan-<版本>.sha256` |

生成方式：`./scripts/package.sh`（可选 `WITH_WHEELHOUSE=1` 带离线依赖、`WITH_EXPERIMENTS=1` 带实验记录）。

> **凭证安全**：含凭证的包不要通过即时通讯、邮件、公共网盘传递，不要放入代码仓库或容器镜像。
> 一旦怀疑泄露，立即在服务商后台作废并重新生成 Key，然后只替换目标机上的 `config/secrets.yaml`。

## 2. 环境要求

| 项 | 要求 |
|---|---|
| 操作系统 | Linux（x86_64 / aarch64，含麒麟、统信等）或 macOS |
| Python | **≥ 3.10**（已验证 3.13；Docker 镜像为 3.12） |
| 内存 | 服务本身约 1 GB；若在同机运行本地模型，另需模型所需内存（4B 约 7 GB，8B Q4 约 6 GB） |
| 网络 | 仅本机访问即可；规划模型为外网 DeepSeek 时需能访问其网关 |

## 3. 方式一：直接运行（推荐用于试用 / 单机）

```bash
unzip zijianguan-<版本>-含凭证.zip      # 或不含凭证的包
cd zijianguan-<版本>
chmod +x run.sh scripts/*.sh             # 个别解压工具会丢失可执行权限时执行
./run.sh                                      # 首次：建 .venv、装依赖、生成配置与演示数据
# 浏览器打开 http://127.0.0.1:8765
```

- 改端口：`PORT=9000 ./run.sh`；指定 Python：`PYTHON=python3.11 ./run.sh`
- 用不含凭证的包时：`cp config/secrets.example.yaml config/secrets.yaml && chmod 600 config/secrets.yaml`，填入 Key（或在 GUI 设置里填写，首次保存时自动写入该文件）。

### 内网离线安装

在能联网、且**与目标机平台和 Python 版本一致**的条件下准备依赖：

```bash
./scripts/build_wheelhouse.sh manylinux2014_x86_64 311     # x86 服务器 + Python 3.11
./scripts/build_wheelhouse.sh manylinux2014_aarch64 311    # 鲲鹏/飞腾等 ARM 服务器
WITH_WHEELHOUSE=1 ./scripts/package.sh
```

目标机上 `./run.sh` 检测到 `wheelhouse/` 会自动离线安装。

## 4. 方式二：Docker（可选，未在本版验证）

```bash
cd zijianguan-<版本>
docker compose up -d --build
# 浏览器打开 http://127.0.0.1:8765
```

- 配置与数据通过挂载卷持久化：`./config`、`./data`。**凭证只通过挂载的 `config/secrets.yaml` 进入容器，`.dockerignore` 已保证不会打进镜像。**
- 访问宿主机上的本地模型（LM Studio / vLLM）：`base_url` 写 `http://host.docker.internal:1234/v1`。
- 内网构建镜像：把 `wheelhouse/`（Linux 平台、Python 3.12）放在项目根目录后再 `docker compose build`。

## 5. 方式三：systemd 常驻服务（服务器）

```bash
sudo useradd -r -m -d /opt/zijianguan zjg
sudo unzip -q zijianguan-<版本>.zip -d /opt && sudo mv /opt/zijianguan-<版本>/* /opt/zijianguan/ && sudo chown -R zjg /opt/zijianguan
sudo -u zjg /opt/zijianguan/run.sh   # 先手动跑一次完成初始化，确认能打开后 Ctrl+C
sudo cp /opt/zijianguan/deploy/zijianguan.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now zijianguan
journalctl -u zijianguan -f          # 查看日志
```

## 6. 访问控制（必读）

**本系统没有登录认证。** 默认只监听 `127.0.0.1`。需要让其他研判人员访问时：

1. 保持服务监听 `127.0.0.1`；
2. 前置 nginx 并开启认证与 HTTPS，参考 `deploy/nginx.conf`（含 SSE 流式推送所需的 `proxy_buffering off`）；
3. 可按网段限制来源（`allow/deny`）。

不要直接 `HOST=0.0.0.0` 暴露到网络。

## 7. 配置

| 文件 | 作用 | 说明 |
|---|---|---|
| `config/llm.yaml` | 规划模型、Agent 模式、Jev 后端 | 也可在 GUI“设置”中修改（保存即写回） |
| `config/secrets.yaml` | API Key | 权限 600；GUI 中填写的 Key 也会写入此文件 |
| `config/topology.yaml` | 单位、网段规划（合成数据生成用） | 接真实数据后以单位-网段表为准 |
| `config/catalog.base.yaml` | 连接器、数据源、视图（解析链） | 运行时副本为 `catalog.yaml`（记录 Agent 新注册的视图） |
| `config/policy.yaml` | 时区、新旧阈值、风险权重、治理器参数 | |

### 规划模型选择

| 场景 | 配置 | 建议模式 |
|---|---|---|
| 能访问外网网关 | `provider: deepseek`（含凭证包已配好） | 自主或混合 |
| 内网部署 DeepSeek（vLLM/SGLang） | `provider: deepseek`，`base_url` 改为内网地址；vLLM 需开启工具调用解析 | 自主或混合 |
| 本地小模型（LM Studio 等） | `provider: openai`，`base_url: http://127.0.0.1:1234/v1`，**必须填 `context_window`**（如 32768） | **混合**（4B 级自主模式实测不可用） |
| 无模型 | `provider: offline` | 离线脚本 |

> 含凭证包中的 DeepSeek 凭证指向外网网关 `vip.gateway.aigpu.cn`，**在隔离内网中无法使用**，需改为内网部署的模型。

### Jev（决策模型）

`jev.backend`：`heuristic`（离线，默认）| `systemone`（标准接口，本地 Ollama/llama.cpp/Laya 或云端）| `llm`（用规划模型）。
后端不可用时自动回退启发式（证据中会注明“回退”）。当前包内配置为 emrank 的 `neohorse/jev-4b`（2026-12-03 实测可用，约 2.4 s/次）；
若返回 403（未开启“允许非 ZDR 上游”），可改用 `cloudflare/clef`。Jev 走外网服务时同样不适用于隔离内网，内网可用 `heuristic` 或本地 System One 服务。

## 8. 接入真实数据

见 `docs/data_sources.md`（数据源需求）、`docs/ledger_integration.md`（台账接入）、`docs/unit_map_spec.md`（单位-网段表规范）。
步骤概要：GUI「数据源 & Tools」→ 接入连接器 → 浏览对象 → 登记数据源 → 组装视图（或交给 Agent 自组装）→ 运行“台账质量体检”。

## 9. 验证

```bash
for t in tests/test_*.py; do .venv/bin/python "$t" | tail -1; done   # 6 组离线测试，不调用任何模型
curl -s http://127.0.0.1:8765/api/assets | head -c 200                # 服务健康检查
```

GUI 中对任一资产点击“离线分析”，能生成画像即部署成功（实测约 4 秒）。
（开发者如需完整测试与文档生成：`.venv/bin/pip install -r requirements-dev.txt`）

## 10. 运维

| 事项 | 做法 |
|---|---|
| 备份 | `data/app.db`（任务、证据、研判记录）、`config/`（不含凭证时另行保管 secrets） |
| 升级 | 解压新版本到新目录 → 拷贝旧版 `config/`、`data/app.db` → 启动验证 → 切换 |
| 日志 | 直接运行：终端输出；systemd：`journalctl -u zijianguan`；Docker：`docker logs zijianguan` |
| 释放本地模型内存 | `lms server stop && lms unload --all` |
| 凭证轮换 | 服务商后台作废旧 Key → 更新 `config/secrets.yaml` → 重启服务 |
