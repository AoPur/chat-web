# Mini OJ

纯 HTML 前端 + Node.js/Express API 的 OJ 演示。账号和会话保存在 SQLite 中；当前题目判题、讨论与排名尚未连接业务数据。

## 本地运行

要求 Node.js 20 或更高版本。克隆仓库后：

```bash
cp .env.example .env
npm install
npm start
```

打开 `http://localhost:3000`。开发环境若未设置 `SESSION_SECRET`，服务会随机生成临时密钥（重启后所有现存会话失效）。数据库默认写入 `data/mini-oj.sqlite`，该目录已被 Git 忽略。

## 生产部署

必须在服务端环境变量中配置：

- `NODE_ENV=production`
- `SESSION_SECRET`：至少 32 个字符的随机强密钥。可用 `openssl rand -base64 48` 生成。
- `APP_ORIGIN`：浏览器访问站点的精确 origin，例如 `https://oj.example.com`，不带路径。
- `DATABASE_PATH`：建议指向持久化磁盘/卷上的 SQLite 文件路径。

使用 HTTPS 和反向代理，并保证代理正确转发 `X-Forwarded-Proto`。应用启用 Helmet 安全响应头、严格同源校验、SameSite=Strict + HttpOnly + Secure（生产）的会话 Cookie、登录/注册速率限制、bcrypt 密码哈希和服务端会话存储。没有启用跨域 CORS。定期备份 SQLite 数据库并限制文件系统访问权限。

静态页面由同一个 Express 服务按允许列表提供；GitHub Pages 不能运行此 API，需将整个项目部署到支持 Node.js 的主机。不要将 `.env`、密钥或数据库文件提交到仓库。

## API

- `POST /api/auth/register`，JSON `{ "username": "用户名", "password": "至少10字节密码" }`
- `POST /api/auth/login`，JSON `{ "username": "用户名", "password": "密码" }`
- `POST /api/auth/logout`
- `GET /api/auth/me`
- `GET /api/health`

注册和登录成功后由服务端设置会话 Cookie。写请求必须来自配置的同源站点。用户名唯一（忽略大小写），密码限制 10–72 UTF-8 字节。
