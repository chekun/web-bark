# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

WebBark is a Bark v2 API-compatible notification recording and display system written in Go. It acts as a middleware that:
1. Records all notifications to a local SQLite database
2. Optionally forwards notifications to iOS Bark devices
3. Provides a web interface to view and manage notifications

## Key Commands

### Development
```bash
# Install dependencies
go mod download

# Run the development server (default port 8080)
go run main.go

# Run with custom port
PORT=3000 go run main.go

# Build binary
go build -o webbark

# Test the API
./test_push.sh
```

### Testing
The `test_push.sh` script provides comprehensive API testing examples covering all Bark v2 features including basic push, badges, priority levels, URLs, auto-copy, batch push, and subtitles.

## Architecture

### Single-File Design
The entire backend is contained in `main.go` (~630 lines). This is intentional for simplicity - do not split into multiple files unless the user explicitly requests it.

### Database Schema
SQLite database (`webbark.db`) with two tables:

**notifications table**: Stores all incoming push notifications with full Bark v2 field support (title, body, badge, sound, icon, group, level, etc.). Indexed on `device_key` and `created_at` for efficient queries.

**devices table**: Stores device configurations for forwarding. Each device has:
- `device_key`: Identifier used in push requests (unique)
- `device_alias`: Human-readable name
- `device_token`: Actual token for forwarding to iOS Bark
- `bark_server_url`: Target Bark server (default: https://api.day.app)
- `enable_forward`: Boolean flag to enable/disable forwarding

### Request Flow
1. Push request arrives at `/push` endpoint
2. Validate required fields (body + at least one device_key)
3. **Check if device exists in device management** - returns 403 Forbidden if device is not registered
4. Save notification to database for each device
5. If forwarding enabled, asynchronously forward to iOS Bark using device_token (goroutine, non-blocking)
6. Return success response immediately

**Important**: Only devices that have been registered in device management (via `/api/devices`) can receive push notifications. Unregistered devices will be rejected with a 403 error.

### API Structure
- **Bark v2 Compatible**: `/push`, `/ping`, `/healthz`, `/info` - fully compatible with Bark protocol
- **WebBark Extensions**:
  - `GET /api/notifications` - Get notifications list
  - `DELETE /api/notifications/{id}` - Delete single notification
  - `DELETE /api/notifications?device_key=xxx` - Delete all notifications for a device (or all if no param)
  - `GET /api/stats` - Get statistics
  - `/api/devices/*` - Device management CRUD
- **Static Files**: Web UI served from `./web` directory (index.html and devices.html)

### Device Key vs Device Token
Critical distinction:
- `device_key`: Used in API requests to WebBark (can be any string)
- `device_token`: The real Bark token for iOS device (only used when forwarding)

This separation allows users to use friendly identifiers in their scripts while keeping actual device tokens private in the database.

### Forwarding Logic
Located in `forwardToBark()` at main.go:205. Only forwards if:
1. `enable_forward` is true
2. `bark_server_url` is set
3. `device_token` is set

The function replaces `device_key` with `device_token` in the request before forwarding.

### CORS Configuration
Full CORS enabled via middleware at main.go:245 (`Access-Control-Allow-Origin: *`) for web UI to access API.

## Web Interface

Two HTML files in `web/` directory:
- `index.html`: Compact notification display with device filtering, statistics, and deletion features
  - Hover over notifications to reveal delete button
  - "清空" button in header to delete all notifications (respects device filter)
  - Each notification shows in a condensed card format with key info
- `devices.html`: Device configuration management (CRUD operations)

Both use Tailwind CSS via CDN and vanilla JavaScript (no framework). The UI automatically fetches device aliases and displays them alongside device keys.

## Bark v2 Protocol Compatibility

Supports all Bark v2 parameters:
- `device_key` / `device_keys`: Single or batch push
- `title`, `subtitle`, `body`: Content fields
- `badge`, `sound`, `icon`: Visual/audio customization
- `group`: Notification grouping
- `level`: Priority (critical/active/timeSensitive/passive)
- `call`: 30-second persistent ringing
- `autoCopy`, `copy`: Auto-copy functionality
- `url`: Click action URL
- `action`: Set to "none" to disable click
- `ciphertext`: Encrypted payload support
- `isArchive`: Archive flag

## Important Notes

- The server uses Go 1.21 with only two dependencies: gorilla/mux for routing and go-sqlite3 for database
- All notification forwarding happens in goroutines to avoid blocking the API response
- The database file is created automatically on first run
- Query limit defaults to 100 notifications if not specified
- Notification queries use LEFT JOIN to include device aliases when available
