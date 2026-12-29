# -*- coding: utf-8 -*-
"""devops 本地加密密码库。

模块:
    crypto      —— scrypt 主密码派生 + AES-256-GCM 逐条加解密
    store       —— vault.db 的读写（唯一掌握密钥的对象）
    server      —— 只绑 127.0.0.1 的本地站点（主密码解锁 → 浏览/复制密码）
    cli         —— 建库 / 增删改查 / 改主密码 / 导入现有凭据 / 起服务
    importers   —— 把散落在 .env、aliyun.db、服务器脚本里的现有凭据一次收进来

@author 国华
"""
__version__ = "1.0.0"
