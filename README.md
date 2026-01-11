# WebBark

一个兼容 [Bark v2 协议](https://github.com/Finb/bark-server/blob/master/docs/API_V2.md) 的通知记录和展示系统。

## 功能特性

- ✅ 完全兼容 Bark v2 API 协议
- 📊 实时通知记录和展示
- 📱 设备管理和配置
- 🔄 自动转发到 iOS Bark
- 🔍 设备筛选和数量控制
- 📈 统计信息展示
- 💾 SQLite 数据持久化
- 🎨 现代化响应式界面

## 快速开始

### 🐳 Docker 部署（推荐）

使用 Docker Compose 一键启动：

```bash
docker-compose up -d
```

详细的 Docker 部署文档请查看 [README-DOCKER.md](README-DOCKER.md)

### 📦 本地开发

**安装依赖:**
```bash
go mod download
```

**运行服务:**
```bash
go run main.go
```

服务将在 `http://localhost:8080` 启动。

**自定义端口:**
```bash
PORT=3000 go run main.go
```

## API 端点

### Bark v2 兼容端点

#### POST /push
发送通知（完全兼容 Bark v2 协议）

**请求示例：**
```bash
curl -X POST http://localhost:8080/push \
  -H "Content-Type: application/json" \
  -d '{
    "device_key": "your_device_key",
    "title": "测试标题",
    "body": "这是通知内容",
    "sound": "bell",
    "badge": 1,
    "level": "active"
  }'
```

**支持的参数：**
- `device_key` (string, 必需*): 设备标识符
- `device_keys` (array): 多设备批量推送
- `body` (string, 必需): 通知内容
- `title` (string): 通知标题
- `subtitle` (string): 副标题
- `badge` (integer): 应用图标角标数字
- `sound` (string): 铃声名称
- `icon` (string): 通知图标 URL
- `group` (string): 分组标识
- `level` (string): 优先级 (critical/active/timeSensitive/passive)
- `volume` (string): 铃声音量
- `call` (string): 设置为 "1" 启用 30 秒持续响铃
- `autoCopy` (string): 设置为 "1" 启用自动复制
- `copy` (string): 自动复制的内容
- `url` (string): 点击跳转 URL
- `action` (string): 设置为 "none" 禁用点击动作
- `ciphertext` (string): 加密推送载荷
- `isArchive` (string): 设置为 "1" 启用应用归档

*`device_key` 或 `device_keys` 至少需要一个

#### GET /ping
服务连接测试

#### GET /healthz
服务健康检查

#### GET /info
服务信息

### WebBark 扩展端点

#### GET /api/notifications
获取通知列表

**查询参数：**
- `device_key` (可选): 筛选特定设备
- `limit` (可选): 限制返回数量，默认 100

**示例：**
```bash
# 获取所有通知（最多 100 条）
curl http://localhost:8080/api/notifications

# 获取特定设备的通知
curl http://localhost:8080/api/notifications?device_key=your_device_key

# 限制返回数量
curl http://localhost:8080/api/notifications?limit=50
```

#### GET /api/stats
获取统计信息

**返回数据：**
```json
{
  "total": 150,
  "recent_24h": 25,
  "by_device": [
    {
      "device_key": "device1",
      "count": 100
    },
    {
      "device_key": "device2",
      "count": 50
    }
  ]
}
```

#### GET /api/devices
获取所有设备配置

#### POST /api/devices
创建新设备配置

**请求体：**
```json
{
  "device_key": "my_device",
  "device_alias": "我的 iPhone",
  "device_token": "your_bark_device_token",
  "bark_server_url": "https://api.day.app",
  "enable_forward": true
}
```

#### PUT /api/devices/{device_key}
更新设备配置

#### DELETE /api/devices/{device_key}
删除设备配置

## Web 界面

### 通知展示界面
访问 `http://localhost:8080` 查看通知展示界面。

**功能：**
- 📋 通知列表展示
- 🔍 设备筛选
- 📊 实时统计
- 🔄 手动刷新
- 📱 响应式设计
- 🏷️ 显示设备别名

### 设备管理界面
访问 `http://localhost:8080/devices.html` 管理设备配置。

**功能：**
- ➕ 添加设备配置
- ✏️ 编辑设备信息
- 🗑️ 删除设备
- 🔑 配置 Device Token
- 🌐 设置 Bark 服务器地址
- 🔄 启用/禁用自动转发

## 设备配置与转发

WebBark 支持设备管理，可以为每个设备配置：

- **Device Key**: 接收通知时使用的设备标识符
- **Device Alias**: 便于识别的设备名称
- **Device Token**: 转发到 iOS Bark 时使用的真实设备令牌
- **Bark Server URL**: Bark 服务器地址（默认为官方 https://api.day.app）
- **Enable Forward**: 是否自动转发到 iOS Bark

当启用转发后，WebBark 会在记录通知的同时自动将其转发到配置的 Bark 服务器，实现：
1. 本地归档所有通知
2. 同步推送到真实 iOS 设备
3. 双重备份，不丢失任何通知

## 数据存储

数据存储在 `webbark.db` SQLite 数据库文件中，包含两个主要表：

### notifications 表
- 存储所有通知记录
- 索引：`device_key`、`created_at`

### devices 表
- 存储设备配置信息
- 唯一索引：`device_key`

## 项目结构

```
WebBark/
├── main.go              # 主程序
├── go.mod               # Go 模块依赖
├── webbark.db           # SQLite 数据库（运行时生成）
├── web/
│   ├── index.html       # 通知展示界面
│   └── devices.html     # 设备管理界面
├── test_push.sh         # API 测试脚本
└── README.md            # 项目文档
```

## 使用场景

1. **Bark 客户端测试**: 作为 Bark 官方服务器的替代品进行本地测试
2. **通知归档**: 记录所有推送的通知，方便后续查看和分析
3. **调试工具**: 查看应用发送的所有通知详情
4. **通知统计**: 分析通知发送频率和设备分布
5. **通知中转**: 接收通知并自动转发到真实 iOS Bark，实现双重备份
6. **多设备管理**: 统一管理多个设备的通知配置

## 开发

### 构建

```bash
go build -o webbark
```

### 运行

```bash
./webbark
```

## 技术栈

- **后端**: Go + Gorilla Mux
- **数据库**: SQLite
- **前端**: HTML + Vanilla JavaScript + Tailwind CSS

## License

MIT
