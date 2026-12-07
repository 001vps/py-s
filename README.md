# Linux 管理面板 · Hostless 部署版

这是对原始 `s.py` 的部署补充仓库。应用本身保持不变，新增 Docker 和 Hostless 配置。

## 文件结构

```text
.
├── s.py
├── Dockerfile
├── start.sh
├── hostless.yaml
├── .dockerignore
├── .gitignore
└── README.md
```

## 重要的平台限制

Hostless Apps 运行的是容器，不是完整 VPS。部署后：

- 系统监控读取的是容器可见的 Linux 信息，不代表宿主机全局数据。
- 进程列表通常只包含容器可见进程。
- `systemctl` 通常不可用，因此不能用它管理 Hostless 宿主机服务。
- 文件管理只能访问容器允许访问的文件根目录。
- 默认关闭 Shell 命令执行（`--no-exec`）。
- 默认文件目录 `/tmp/panel-files` 是临时目录，重建或重新部署后不要假设文件仍然存在。
- 原程序把登录会话保存在内存中，因此配置为单副本，避免多副本之间会话不共享。

如果你的目标是管理一台独立 Linux VPS 的宿主机进程、systemd 服务和完整文件系统，应将原程序部署在那台 VPS 上，而不是 Hostless 容器中。

## 推送到 GitHub

1. 在 GitHub 新建一个空仓库。
2. 将本目录中的全部文件上传到仓库根目录。
3. 确认 `s.py`、`Dockerfile`、`start.sh` 和 `hostless.yaml` 都在根目录。
4. 不要上传 `.env`、密码或其他密钥。

也可以在本目录执行：

```bash
git init
git add .
git commit -m "Prepare Linux panel for Hostless"
git branch -M main
git remote add origin https://github.com/YOUR_NAME/YOUR_REPOSITORY.git
git push -u origin main
```

## Hostless 部署步骤

1. 登录 https://hostless.cloud/。
2. 创建一个 **App**，选择 GitHub 作为代码来源。
3. 选择刚才创建的仓库和 `main` 分支。
4. Build System 选择 Docker（仓库中的 `hostless.yaml` 也声明了 Docker）。
5. Dockerfile 路径设为 `Dockerfile`。
6. 在 App → Settings → Environment variables 添加：

   | 名称 | 示例值 | 说明 |
   |---|---|---|
   | `PANEL_PASSWORD` | 自己生成的长随机密码 | 必填，不要使用示例密码 |
   | `PANEL_FILE_ROOT` | `/tmp/panel-files` | 文件管理根目录 |
   | `PANEL_MAX_UPLOAD_MB` | `32` | 单文件上传上限，单位 MB |

7. 保存并部署，等待健康检查通过。
8. 打开 Hostless 分配给应用的 HTTPS 地址，使用 `PANEL_PASSWORD` 的值登录。

Hostless 会提供运行时 `PORT`。`start.sh` 会读取该变量并监听 `0.0.0.0`，不需要手动固定端口。

## 持久化文件（可选）

默认 `/tmp/panel-files` 仅用于临时文件。

如果需要文件在重新部署后保留：

1. 在 Hostless App 的 Storage 设置中创建并挂载持久化磁盘，挂载路径设为 `/data`。
2. 将环境变量 `PANEL_FILE_ROOT` 改为 `/data`。
3. 重新部署。

只有写入挂载目录的文件会持久化。不要把密码或密钥放进文件管理目录。

## 本地 Docker 测试

```bash
docker build -t linux-panel .
docker run --rm -p 8080:8080 \
  -e PANEL_PASSWORD='请替换成长随机密码' \
  -e PANEL_FILE_ROOT=/tmp/panel-files \
  linux-panel
```

访问 `http://localhost:8080/`。

## 安全说明

- 本部署配置强制要求设置 `PANEL_PASSWORD`，不会使用原程序默认的 `admin`。
- 默认禁用任意 Shell 命令执行。
- 不要为了启用终端而直接删除 `--no-exec` 并将服务暴露到公网。
- 不要把 Hostless 环境变量、访问令牌或密码提交到 GitHub。
- 即使关闭 Shell，面板仍然提供文件写入、删除、进程终止和服务操作接口；请只向可信用户开放。
- 建议使用足够长且唯一的密码，并限制应用访问权限。

## 原程序说明

原始 `s.py` 采用 Python 标准库，无需安装第三方 Python 包。它包含的完整功能和 API 以原文件为准；本仓库只补充容器构建、启动和 Hostless 配置，不声称容器具备宿主机管理权限。
