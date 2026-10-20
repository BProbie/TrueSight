# TrueSight / 明鉴 —— 单机部署镜像（多阶段构建）
#
# 为什么要多阶段：前端需要 Node 构建，服务端只需要 Python 运行时。
# 多阶段能把 Node 与源码构建缓存全部留在构建阶段，最终镜像只带运行所需内容。
#
# 构建（在仓库根目录执行）：
#   docker build -f deploy/Dockerfile -t truesight:0.1.0 .
#
# 运行：
#   docker run --rm -p 127.0.0.1:8000:8000 \
#     -v truesight-data:/app/server/data \
#     -e TRUESIGHT_SECRET_KEY=<你的主密钥> \
#     -e TRUESIGHT_MODE=local \
#     truesight:0.1.0
#
# 注意：默认只监听 127.0.0.1，镜像本身不提供 TLS；对外暴露请经反向代理
#（见 deploy/nginx/truesight.conf），且务必先替换主密钥。

# ---------------------------------------------------------------------------
# 阶段 1：构建前端（web-client 与 admin-console）
# ---------------------------------------------------------------------------
FROM node:22-alpine AS frontend

WORKDIR /build/frontend

# 先只拷贝清单文件，让依赖层可缓存
COPY frontend/package.json frontend/package-lock.json* ./
COPY frontend/apps/web-client/package.json apps/web-client/
COPY frontend/apps/admin-console/package.json apps/admin-console/
COPY frontend/packages/shared/package.json packages/shared/

RUN npm install --no-audit --no-fund

COPY frontend/ ./
RUN npm run build

# ---------------------------------------------------------------------------
# 阶段 2：Python 运行时
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app/server

# 依赖单独一层，源码改动不会让依赖重装
COPY server/pyproject.toml ./
COPY server/README.md ./
RUN pip install --no-cache-dir -e ".[dev]" || pip install --no-cache-dir -e .

COPY server/ ./
# 前端产物按服务端约定的目录结构放入（frontend/apps/<app>/dist）
COPY --from=frontend /build/frontend/apps/web-client/dist /app/frontend/apps/web-client/dist
COPY --from=frontend /build/frontend/apps/admin-console/dist /app/frontend/apps/admin-console/dist

ENV TRUESIGHT_FRONTEND_DIR=/app/frontend \
    TRUESIGHT_DATA_DIR=/app/server/data \
    TRUESIGHT_HOST=0.0.0.0 \
    TRUESIGHT_PORT=8000

# 数据目录（数据库 / 证据链）挂卷持久化
VOLUME ["/app/server/data"]

EXPOSE 8000

# 健康检查：失败即由编排层重启（接口优先，页面与检测能力可降级）
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3).status == 200 else 1)"

# 工厂模式启动：应用在导入期不做任何副作用（建库、建目录都在 lifespan 内）
CMD ["python", "-m", "uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
