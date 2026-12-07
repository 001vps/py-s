
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive

WORKDIR /app

# 安装常用 Linux 管理工具
RUN apt-get update && apt-get install -y --no-install-recommends \
    # 基础工具
    bash \
    coreutils \
    util-linux \
    procps \
    findutils \
    grep \
    sed \
    gawk \
    file \
    less \
    nano \
    vim-tiny \
    # 网络工具
    curl \
    wget \
    ca-certificates \
    iproute2 \
    iputils-ping \
    net-tools \
    dnsutils \
    traceroute \
    lsof \
    # 文件压缩与管理
    tar \
    gzip \
    bzip2 \
    xz-utils \
    zip \
    unzip \
    rsync \
    # 进程与系统诊断
    htop \
    psmisc \
    ncdu \
    # Python 常用辅助
    git \
    jq \
    openssl \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# 复制程序
COPY s.py /app/s.py
COPY start.sh /app/start.sh

RUN chmod 0755 /app/start.sh \
    && mkdir -p /tmp/panel-files

# 容器内部使用 root
USER root

EXPOSE 8080

CMD ["sh", "/app/start.sh"]
