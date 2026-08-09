# ReVoHive 容器部署

正式版本镜像发布到 GitHub Container Registry：

```text
ghcr.io/revohive/revohive
```

## 快速开始

创建运行目录和配置：

```bash
mkdir -p vohive/{config,data,logs}
cd vohive
```

将以下内容保存为 `config/config.yaml`：

```yaml
server:
  port: 7575
  debug: false

web:
  username: admin
  password: admin123
```

将以下内容保存为 `docker-compose.yml`：

```yaml
services:
  vohive:
    image: ghcr.io/revohive/revohive:latest
    container_name: vohive
    restart: unless-stopped
    network_mode: host
    privileged: true
    volumes:
      - ./config:/app/config
      - ./data:/app/data
      - ./logs:/app/logs
      - /dev:/dev
    environment:
      TZ: Asia/Hong_Kong
      CONFIG_PATH: /app/config/config.yaml
```

启动服务：

```bash
docker compose up -d
```

然后访问 `http://YOUR_IP:7575`。首次登录后应立即修改默认密码 `admin` / `admin123`。

## 镜像标签

| 标签 | 说明 |
| --- | --- |
| `latest` | 最新稳定版 |
| `vX.Y.Z` | 与 Git tag 完全一致的版本 |
| `X.Y.Z` | 不带 `v` 的精确版本 |
| `X.Y` | 同一 minor 系列的最新版本 |

正式镜像支持 `linux/amd64` 和 `linux/arm64`。nightly 目前只作为 GitHub Actions artifact 和 prerelease 二进制发布，不覆盖稳定容器标签。

> [!NOTE]
> GHCR 包首次发布后，仓库管理员需要在 package settings 中将其可见性设为 public；在此之前拉取镜像需要先执行 `docker login ghcr.io`。

完整项目文档见 [revohive/revohive](https://github.com/revohive/revohive)。
