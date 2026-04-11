package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/mux"
	_ "modernc.org/sqlite"
	"golang.org/x/crypto/bcrypt"
)

//go:embed web/*
var webFS embed.FS

// PushRequest represents the Bark v2 API push request
type PushRequest struct {
	DeviceKey  string   `json:"device_key,omitempty"`
	DeviceKeys []string `json:"device_keys,omitempty"`
	Body       string   `json:"body,omitempty"`
	Title      string   `json:"title,omitempty"`
	Subtitle   string   `json:"subtitle,omitempty"`
	Badge      *int     `json:"badge,omitempty"`
	Sound      string   `json:"sound,omitempty"`
	Icon       string   `json:"icon,omitempty"`
	Group      string   `json:"group,omitempty"`
	Level      string   `json:"level,omitempty"`
	Volume     string   `json:"volume,omitempty"`
	Call       string   `json:"call,omitempty"`
	AutoCopy   string   `json:"autoCopy,omitempty"`
	Copy       string   `json:"copy,omitempty"`
	URL        string   `json:"url,omitempty"`
	Action     string   `json:"action,omitempty"`
	Ciphertext string   `json:"ciphertext,omitempty"`
	IsArchive  string   `json:"isArchive,omitempty"`
}

// PushResponse represents the API response
type PushResponse struct {
	Code      int    `json:"code"`
	Message   string `json:"message"`
	Timestamp int64  `json:"timestamp"`
}

// Notification represents a stored notification record
type Notification struct {
	ID          int64  `json:"id"`
	DeviceKey   string `json:"device_key"`
	DeviceAlias string `json:"device_alias,omitempty"`
	Title       string `json:"title"`
	Subtitle    string `json:"subtitle"`
	Body        string `json:"body"`
	Badge       *int   `json:"badge"`
	Sound       string `json:"sound"`
	Icon        string `json:"icon"`
	Group       string `json:"group"`
	Level       string `json:"level"`
	Volume      string `json:"volume"`
	Call        string `json:"call"`
	AutoCopy    string `json:"autoCopy"`
	Copy        string `json:"copy"`
	URL         string `json:"url"`
	Action      string `json:"action"`
	Ciphertext  string `json:"ciphertext"`
	IsArchive   string `json:"isArchive"`
	CreatedAt   string `json:"created_at"`
}

// UserRef represents a lightweight user reference
type UserRef struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
}

// Device represents a device configuration
type Device struct {
	ID            int64     `json:"id"`
	DeviceKey     string    `json:"device_key"`
	DeviceAlias   string    `json:"device_alias"`
	DeviceToken   string    `json:"device_token"`
	BarkServerURL string    `json:"bark_server_url"`
	EnableForward bool      `json:"enable_forward"`
	Users         []UserRef `json:"users,omitempty"`   // populated in GET responses
	UserIDs       []int64   `json:"user_ids,omitempty"` // used in POST/PUT requests
	CreatedAt     string    `json:"created_at"`
	UpdatedAt     string    `json:"updated_at"`
}

// User represents a user account
type User struct {
	ID           int64  `json:"id"`
	Username     string `json:"username"`
	Role         string `json:"role"`
	PasswordHash string `json:"-"`
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// LoginRequest represents login request
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// LoginResponse represents login response
type LoginResponse struct {
	Token    string `json:"token"`
	Username string `json:"username"`
	Role     string `json:"role"`
}

// CreateUserRequest represents admin create user request
type CreateUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"` // "admin" or "user"
}

// UpdateUserRequest represents admin update user request
type UpdateUserRequest struct {
	Role        string `json:"role"`
	NewPassword string `json:"new_password"`
}

// TokenClaims holds parsed JWT claims
type TokenClaims struct {
	Username string
	UserID   int64
	Role     string
}

// ChangePasswordRequest represents change password request
type ChangePasswordRequest struct {
	OldPassword string `json:"old_password"`
	NewPassword string `json:"new_password"`
}

// ChangeUsernameRequest represents change username request
type ChangeUsernameRequest struct {
	Password    string `json:"password"`
	NewUsername string `json:"new_username"`
}

var db *sql.DB
var jwtSecret []byte
var allowedIPNets []*net.IPNet

// Initialize JWT secret
func initJWTSecret() {
	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		// Generate random secret
		randomBytes := make([]byte, 32)
		_, err := rand.Read(randomBytes)
		if err != nil {
			log.Fatal("Failed to generate random JWT secret:", err)
		}
		jwtSecret = randomBytes
		log.Printf("WARNING: JWT_SECRET not set, using random generated secret. Set JWT_SECRET environment variable for production use.")
	} else {
		jwtSecret = []byte(secret)
	}
}

// Initialize IP whitelist
func initIPWhitelist() {
	allowedIPs := os.Getenv("ALLOWED_IPS")
	if allowedIPs == "" {
		log.Printf("IP whitelist not configured. Web UI accessible from all IPs.")
		return
	}

	ipList := strings.Split(allowedIPs, ",")
	for _, ipStr := range ipList {
		ipStr = strings.TrimSpace(ipStr)
		if ipStr == "" {
			continue
		}

		// Check if it's a CIDR notation
		if !strings.Contains(ipStr, "/") {
			// Single IP, add /32 for IPv4 or /128 for IPv6
			if strings.Contains(ipStr, ":") {
				ipStr += "/128"
			} else {
				ipStr += "/32"
			}
		}

		_, ipNet, err := net.ParseCIDR(ipStr)
		if err != nil {
			log.Printf("WARNING: Invalid IP/CIDR '%s' in ALLOWED_IPS: %v", ipStr, err)
			continue
		}

		allowedIPNets = append(allowedIPNets, ipNet)
	}

	if len(allowedIPNets) > 0 {
		log.Printf("IP whitelist enabled: %d IP range(s) configured", len(allowedIPNets))
	}
}

// Check if IP is allowed
func isIPAllowed(ipStr string) bool {
	// If no whitelist configured, allow all
	if len(allowedIPNets) == 0 {
		return true
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	for _, ipNet := range allowedIPNets {
		if ipNet.Contains(ip) {
			return true
		}
	}

	return false
}

// Get client IP from request
func getClientIP(r *http.Request) string {
	// Check X-Forwarded-For header first (for reverse proxy)
	xff := r.Header.Get("X-Forwarded-For")
	if xff != "" {
		ips := strings.Split(xff, ",")
		if len(ips) > 0 {
			return strings.TrimSpace(ips[0])
		}
	}

	// Check X-Real-IP header
	xri := r.Header.Get("X-Real-IP")
	if xri != "" {
		return xri
	}

	// Use RemoteAddr
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// Hash password using bcrypt
func hashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(bytes), err
}

// Check password against hash
func checkPassword(password, hash string) bool {
	err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	return err == nil
}

// Generate JWT token
func generateToken(user *User) (string, error) {
	claims := jwt.MapClaims{
		"username": user.Username,
		"user_id":  user.ID,
		"role":     user.Role,
		"exp":      time.Now().Add(30 * 24 * time.Hour).Unix(), // 30 days
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(jwtSecret)
}

// Verify JWT token
func verifyToken(tokenString string) (*TokenClaims, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return jwtSecret, nil
	})

	if err != nil {
		return nil, err
	}

	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
		username, ok := claims["username"].(string)
		if !ok {
			return nil, fmt.Errorf("invalid token claims")
		}
		var userID int64
		if uid, ok := claims["user_id"].(float64); ok {
			userID = int64(uid)
		}
		role, _ := claims["role"].(string)
		return &TokenClaims{Username: username, UserID: userID, Role: role}, nil
	}

	return nil, fmt.Errorf("invalid token")
}

// Get user by username
func getUserByUsername(username string) (*User, error) {
	var user User
	err := db.QueryRow(`
		SELECT id, username, password_hash, role, created_at, updated_at
		FROM users WHERE username = ?
	`, username).Scan(&user.ID, &user.Username, &user.PasswordHash, &user.Role, &user.CreatedAt, &user.UpdatedAt)

	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &user, nil
}

// Create default user
func createDefaultUser() error {
	// Check if users table is empty
	var count int
	err := db.QueryRow("SELECT COUNT(*) FROM users").Scan(&count)
	if err != nil {
		return err
	}

	if count > 0 {
		return nil // Users already exist
	}

	// Get default credentials from environment
	username := os.Getenv("DEFAULT_USERNAME")
	if username == "" {
		username = "admin"
	}

	password := os.Getenv("DEFAULT_PASSWORD")
	if password == "" {
		password = "admin"
	}

	// Hash password
	passwordHash, err := hashPassword(password)
	if err != nil {
		return err
	}

	// Insert default user as admin
	_, err = db.Exec(`
		INSERT INTO users (username, password_hash, role)
		VALUES (?, ?, 'admin')
	`, username, passwordHash)

	if err != nil {
		return err
	}

	log.Printf("Default user created: %s", username)
	return nil
}

func initDB() error {
	var err error
	// 支持通过环境变量配置数据库路径，默认为当前目录
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "./webbark.db"
	}
	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		return err
	}

	// Create notifications table
	createNotificationsTableSQL := `CREATE TABLE IF NOT EXISTS notifications (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		device_key TEXT NOT NULL,
		title TEXT,
		subtitle TEXT,
		body TEXT NOT NULL,
		badge INTEGER,
		sound TEXT,
		icon TEXT,
		group_name TEXT,
		level TEXT,
		volume TEXT,
		call TEXT,
		auto_copy TEXT,
		copy TEXT,
		url TEXT,
		action TEXT,
		ciphertext TEXT,
		is_archive TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);`

	_, err = db.Exec(createNotificationsTableSQL)
	if err != nil {
		return err
	}

	// Create devices table
	createDevicesTableSQL := `CREATE TABLE IF NOT EXISTS devices (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		device_key TEXT NOT NULL UNIQUE,
		device_alias TEXT NOT NULL,
		device_token TEXT,
		bark_server_url TEXT,
		enable_forward BOOLEAN DEFAULT 0,
		user_id INTEGER REFERENCES users(id),
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);`

	_, err = db.Exec(createDevicesTableSQL)
	if err != nil {
		return err
	}

	// Create device_users join table for many-to-many device-user ownership
	createDeviceUsersTableSQL := `CREATE TABLE IF NOT EXISTS device_users (
		device_key TEXT NOT NULL,
		user_id INTEGER NOT NULL REFERENCES users(id),
		PRIMARY KEY (device_key, user_id)
	);`

	_, err = db.Exec(createDeviceUsersTableSQL)
	if err != nil {
		return err
	}

	// Create indexes
	_, err = db.Exec("CREATE INDEX IF NOT EXISTS idx_device_key ON notifications(device_key);")
	if err != nil {
		return err
	}

	_, err = db.Exec("CREATE INDEX IF NOT EXISTS idx_created_at ON notifications(created_at DESC);")
	if err != nil {
		return err
	}

	_, err = db.Exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_device_key_unique ON devices(device_key);")
	if err != nil {
		return err
	}

	// Create users table
	createUsersTableSQL := `CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		role TEXT NOT NULL DEFAULT 'user',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);`

	_, err = db.Exec(createUsersTableSQL)
	if err != nil {
		return err
	}

	// Migrations for existing databases (ignore errors for already-existing columns)
	db.Exec("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'admin'")
	db.Exec("ALTER TABLE devices ADD COLUMN user_id INTEGER REFERENCES users(id)")

	// Create device_users table (for existing installations, idempotent due to IF NOT EXISTS)
	// Migrate existing devices.user_id to device_users
	db.Exec(`INSERT OR IGNORE INTO device_users (device_key, user_id)
		SELECT device_key, user_id FROM devices WHERE user_id IS NOT NULL`)

	db.Exec("CREATE INDEX IF NOT EXISTS idx_device_users_user_id ON device_users(user_id);")

	// Create default user if users table is empty
	err = createDefaultUser()
	if err != nil {
		return err
	}

	// Assign existing devices to first admin user if unassigned
	db.Exec("UPDATE devices SET user_id = (SELECT id FROM users ORDER BY id LIMIT 1) WHERE user_id IS NULL")

	// Migrate newly-assigned devices into device_users as well
	db.Exec(`INSERT OR IGNORE INTO device_users (device_key, user_id)
		SELECT device_key, user_id FROM devices WHERE user_id IS NOT NULL`)

	return nil
}

func saveNotification(req PushRequest, deviceKey string) error {
	insertSQL := `INSERT INTO notifications
		(device_key, title, subtitle, body, badge, sound, icon, group_name, level,
		 volume, call, auto_copy, copy, url, action, ciphertext, is_archive)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

	_, err := db.Exec(insertSQL,
		deviceKey,
		req.Title,
		req.Subtitle,
		req.Body,
		req.Badge,
		req.Sound,
		req.Icon,
		req.Group,
		req.Level,
		req.Volume,
		req.Call,
		req.AutoCopy,
		req.Copy,
		req.URL,
		req.Action,
		req.Ciphertext,
		req.IsArchive,
	)
	return err
}

// Get device configuration
func getDeviceConfig(deviceKey string) (*Device, error) {
	var device Device
	err := db.QueryRow(`
		SELECT id, device_key, device_alias, device_token, bark_server_url, enable_forward, created_at, updated_at
		FROM devices WHERE device_key = ?
	`, deviceKey).Scan(
		&device.ID,
		&device.DeviceKey,
		&device.DeviceAlias,
		&device.DeviceToken,
		&device.BarkServerURL,
		&device.EnableForward,
		&device.CreatedAt,
		&device.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &device, nil
}

// getDeviceUsers fetches the list of users associated with a device
func getDeviceUsers(deviceKey string) []UserRef {
	rows, err := db.Query(`
		SELECT u.id, u.username FROM device_users du
		JOIN users u ON du.user_id = u.id
		WHERE du.device_key = ?
		ORDER BY u.id
	`, deviceKey)
	if err != nil {
		return nil
	}
	defer rows.Close()
	users := make([]UserRef, 0)
	for rows.Next() {
		var u UserRef
		rows.Scan(&u.ID, &u.Username)
		users = append(users, u)
	}
	return users
}

// Forward to iOS Bark
func forwardToBark(device *Device, req PushRequest) error {
	if !device.EnableForward || device.BarkServerURL == "" || device.DeviceToken == "" {
		return nil
	}

	// Build Bark push URL
	url := fmt.Sprintf("%s/push", device.BarkServerURL)

	// Create forward request
	forwardReq := req
	forwardReq.DeviceKey = device.DeviceToken
	forwardReq.DeviceKeys = nil // clear batch keys, only use single token

	jsonData, err := json.Marshal(forwardReq)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %v", err)
	}

	// Send HTTP request
	httpReq, err := http.NewRequest("POST", url, bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to create request: %v", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("failed to send request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("bark server returned status %d", resp.StatusCode)
	}

	log.Printf("Successfully forwarded notification to Bark for device %s", device.DeviceKey)
	return nil
}

// CORS middleware
func enableCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// IP whitelist middleware
func ipWhitelistMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := getClientIP(r)

		if !isIPAllowed(clientIP) {
			log.Printf("Access denied for IP: %s", clientIP)
			http.Error(w, "Access denied: IP not allowed", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// Auth middleware
func authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Extract token from Authorization header
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			http.Error(w, "Authorization header required", http.StatusUnauthorized)
			return
		}

		// Check Bearer token format
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || parts[0] != "Bearer" {
			http.Error(w, "Invalid authorization header format", http.StatusUnauthorized)
			return
		}

		tokenString := parts[1]

		// Verify token
		claims, err := verifyToken(tokenString)
		if err != nil {
			http.Error(w, "Invalid token: "+err.Error(), http.StatusUnauthorized)
			return
		}

		// Add claims to context
		ctx := context.WithValue(r.Context(), "username", claims.Username)
		ctx = context.WithValue(ctx, "user_id", claims.UserID)
		ctx = context.WithValue(ctx, "role", claims.Role)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// isAdmin checks if the current request is from an admin user
func isAdmin(r *http.Request) bool {
	role, _ := r.Context().Value("role").(string)
	return role == "admin"
}

// contextUserID returns the user ID from request context
func contextUserID(r *http.Request) int64 {
	id, _ := r.Context().Value("user_id").(int64)
	return id
}

// adminMiddleware restricts access to admin users only
func adminMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			http.Error(w, "Admin access required", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Push handler - compatible with Bark v2 API
func pushHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	var req PushRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		response := PushResponse{
			Code:      400,
			Message:   "Invalid request body: " + err.Error(),
			Timestamp: time.Now().Unix(),
		}
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(response)
		return
	}

	// Validate required fields
	if req.Body == "" {
		response := PushResponse{
			Code:      400,
			Message:   "Body is required",
			Timestamp: time.Now().Unix(),
		}
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(response)
		return
	}

	// Handle both single device_key and multiple device_keys
	deviceKeys := make([]string, 0)
	if req.DeviceKey != "" {
		deviceKeys = append(deviceKeys, req.DeviceKey)
	}
	if len(req.DeviceKeys) > 0 {
		deviceKeys = append(deviceKeys, req.DeviceKeys...)
	}

	if len(deviceKeys) == 0 {
		response := PushResponse{
			Code:      400,
			Message:   "device_key or device_keys is required",
			Timestamp: time.Now().Unix(),
		}
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(response)
		return
	}

	// Save notification and forward for each device
	for _, deviceKey := range deviceKeys {
		// Check if device exists in device management
		deviceConfig, err := getDeviceConfig(deviceKey)
		if err != nil {
			log.Printf("Error getting device config for %s: %v", deviceKey, err)
			response := PushResponse{
				Code:      500,
				Message:   "Failed to check device: " + err.Error(),
				Timestamp: time.Now().Unix(),
			}
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(response)
			return
		}

		// Device must be registered in device management
		if deviceConfig == nil {
			log.Printf("Device not registered: %s", deviceKey)
			response := PushResponse{
				Code:      403,
				Message:   fmt.Sprintf("Device '%s' is not registered. Please add it in device management first.", deviceKey),
				Timestamp: time.Now().Unix(),
			}
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(response)
			return
		}

		// Save notification
		if err := saveNotification(req, deviceKey); err != nil {
			log.Printf("Error saving notification for device %s: %v", deviceKey, err)
			response := PushResponse{
				Code:      500,
				Message:   "Failed to save notification: " + err.Error(),
				Timestamp: time.Now().Unix(),
			}
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(response)
			return
		}

		// Forward if enabled
		if deviceConfig.EnableForward {
			// Forward to iOS Bark (non-blocking)
			go func(dev *Device, r PushRequest) {
				if err := forwardToBark(dev, r); err != nil {
					log.Printf("Error forwarding to Bark for device %s: %v", dev.DeviceKey, err)
				}
			}(deviceConfig, req)
		}
	}

	response := PushResponse{
		Code:      200,
		Message:   "success",
		Timestamp: time.Now().Unix(),
	}
	json.NewEncoder(w).Encode(response)
}

// Get notifications handler
func getNotificationsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	deviceKey := r.URL.Query().Get("device_key")
	limit := r.URL.Query().Get("limit")
	if limit == "" {
		limit = "100"
	}

	var rows *sql.Rows
	var err error

	if isAdmin(r) {
		if deviceKey != "" {
			rows, err = db.Query(`
				SELECT n.id, n.device_key, COALESCE(d.device_alias, '') as device_alias,
					   n.title, n.subtitle, n.body, n.badge, n.sound, n.icon,
					   n.group_name, n.level, n.volume, n.call, n.auto_copy, n.copy,
					   n.url, n.action, n.ciphertext, n.is_archive, n.created_at
				FROM notifications n
				LEFT JOIN devices d ON n.device_key = d.device_key
				WHERE n.device_key = ?
				ORDER BY n.created_at DESC
				LIMIT ?`, deviceKey, limit)
		} else {
			rows, err = db.Query(`
				SELECT n.id, n.device_key, COALESCE(d.device_alias, '') as device_alias,
					   n.title, n.subtitle, n.body, n.badge, n.sound, n.icon,
					   n.group_name, n.level, n.volume, n.call, n.auto_copy, n.copy,
					   n.url, n.action, n.ciphertext, n.is_archive, n.created_at
				FROM notifications n
				LEFT JOIN devices d ON n.device_key = d.device_key
				ORDER BY n.created_at DESC
				LIMIT ?`, limit)
		}
	} else {
		// Non-admin: only show notifications for their own devices
		if deviceKey != "" {
			rows, err = db.Query(`
				SELECT n.id, n.device_key, COALESCE(d.device_alias, '') as device_alias,
					   n.title, n.subtitle, n.body, n.badge, n.sound, n.icon,
					   n.group_name, n.level, n.volume, n.call, n.auto_copy, n.copy,
					   n.url, n.action, n.ciphertext, n.is_archive, n.created_at
				FROM notifications n
				LEFT JOIN devices d ON n.device_key = d.device_key
				WHERE n.device_key = ? AND n.device_key IN (SELECT device_key FROM device_users WHERE user_id = ?)
				ORDER BY n.created_at DESC
				LIMIT ?`, deviceKey, contextUserID(r), limit)
		} else {
			rows, err = db.Query(`
				SELECT n.id, n.device_key, COALESCE(d.device_alias, '') as device_alias,
					   n.title, n.subtitle, n.body, n.badge, n.sound, n.icon,
					   n.group_name, n.level, n.volume, n.call, n.auto_copy, n.copy,
					   n.url, n.action, n.ciphertext, n.is_archive, n.created_at
				FROM notifications n
				LEFT JOIN devices d ON n.device_key = d.device_key
				WHERE n.device_key IN (SELECT device_key FROM device_users WHERE user_id = ?)
				ORDER BY n.created_at DESC
				LIMIT ?`, contextUserID(r), limit)
		}
	}

	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	notifications := make([]Notification, 0)
	for rows.Next() {
		var n Notification
		err := rows.Scan(
			&n.ID, &n.DeviceKey, &n.DeviceAlias, &n.Title, &n.Subtitle, &n.Body,
			&n.Badge, &n.Sound, &n.Icon, &n.Group, &n.Level,
			&n.Volume, &n.Call, &n.AutoCopy, &n.Copy, &n.URL,
			&n.Action, &n.Ciphertext, &n.IsArchive, &n.CreatedAt,
		)
		if err != nil {
			log.Printf("Error scanning row: %v", err)
			continue
		}
		notifications = append(notifications, n)
	}

	json.NewEncoder(w).Encode(notifications)
}

// Get notification stats handler
func getStatsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	stats := make(map[string]interface{})

	if isAdmin(r) {
		// Admin: global stats
		var total int
		db.QueryRow("SELECT COUNT(*) FROM notifications").Scan(&total)
		stats["total"] = total

		rows, err := db.Query(`
			SELECT device_key, COUNT(*) as count
			FROM notifications
			GROUP BY device_key
			ORDER BY count DESC
		`)
		if err == nil {
			defer rows.Close()
			devices := make([]map[string]interface{}, 0)
			for rows.Next() {
				var deviceKey string
				var count int
				rows.Scan(&deviceKey, &count)
				devices = append(devices, map[string]interface{}{
					"device_key": deviceKey,
					"count":      count,
				})
			}
			stats["by_device"] = devices
		}

		var recent24h int
		db.QueryRow("SELECT COUNT(*) FROM notifications WHERE created_at >= datetime('now', '-1 day')").Scan(&recent24h)
		stats["recent_24h"] = recent24h
	} else {
		// Non-admin: only their devices
		userID := contextUserID(r)
		var total int
		db.QueryRow(`
			SELECT COUNT(*) FROM notifications
			WHERE device_key IN (SELECT device_key FROM device_users WHERE user_id = ?)
		`, userID).Scan(&total)
		stats["total"] = total

		rows, err := db.Query(`
			SELECT n.device_key, COUNT(*) as count
			FROM notifications n
			WHERE n.device_key IN (SELECT device_key FROM device_users WHERE user_id = ?)
			GROUP BY n.device_key
			ORDER BY count DESC
		`, userID)
		if err == nil {
			defer rows.Close()
			devices := make([]map[string]interface{}, 0)
			for rows.Next() {
				var deviceKey string
				var count int
				rows.Scan(&deviceKey, &count)
				devices = append(devices, map[string]interface{}{
					"device_key": deviceKey,
					"count":      count,
				})
			}
			stats["by_device"] = devices
		}

		var recent24h int
		db.QueryRow(`
			SELECT COUNT(*) FROM notifications
			WHERE created_at >= datetime('now', '-1 day')
			AND device_key IN (SELECT device_key FROM device_users WHERE user_id = ?)
		`, userID).Scan(&recent24h)
		stats["recent_24h"] = recent24h
	}

	json.NewEncoder(w).Encode(stats)
}

// Ping handler
func pingHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"message": "pong"})
}

// Healthz handler
func healthzHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
}

// Info handler
func infoHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"version":     "1.0.0",
		"name":        "WebBark",
		"description": "Bark v2 API compatible notification recorder",
	})
}

// Get all devices handler
func getDevicesHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	var rows *sql.Rows
	var err error

	if isAdmin(r) {
		rows, err = db.Query(`
			SELECT id, device_key, device_alias, device_token, bark_server_url,
				   enable_forward, created_at, updated_at
			FROM devices ORDER BY created_at DESC
		`)
	} else {
		rows, err = db.Query(`
			SELECT d.id, d.device_key, d.device_alias, d.device_token, d.bark_server_url,
				   d.enable_forward, d.created_at, d.updated_at
			FROM devices d
			WHERE d.device_key IN (SELECT device_key FROM device_users WHERE user_id = ?)
			ORDER BY d.created_at DESC
		`, contextUserID(r))
	}

	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	devices := make([]Device, 0)
	for rows.Next() {
		var d Device
		err := rows.Scan(&d.ID, &d.DeviceKey, &d.DeviceAlias, &d.DeviceToken,
			&d.BarkServerURL, &d.EnableForward, &d.CreatedAt, &d.UpdatedAt)
		if err != nil {
			log.Printf("Error scanning device row: %v", err)
			continue
		}
		d.Users = getDeviceUsers(d.DeviceKey)
		devices = append(devices, d)
	}

	json.NewEncoder(w).Encode(devices)
}

// Create device handler
func createDeviceHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	var device Device
	if err := json.NewDecoder(r.Body).Decode(&device); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if device.DeviceKey == "" || device.DeviceAlias == "" {
		http.Error(w, "device_key and device_alias are required", http.StatusBadRequest)
		return
	}

	result, err := db.Exec(`
		INSERT INTO devices (device_key, device_alias, device_token, bark_server_url, enable_forward)
		VALUES (?, ?, ?, ?, ?)
	`, device.DeviceKey, device.DeviceAlias, device.DeviceToken, device.BarkServerURL, device.EnableForward)
	if err != nil {
		log.Printf("Error creating device: %v", err)
		http.Error(w, "Failed to create device: "+err.Error(), http.StatusInternalServerError)
		return
	}

	id, _ := result.LastInsertId()
	device.ID = id

	// Determine which users to assign
	userIDs := device.UserIDs
	if !isAdmin(r) {
		// Non-admin always owns their own device
		userIDs = []int64{contextUserID(r)}
	} else if len(userIDs) == 0 {
		// Admin with no user_ids specified: assign to self
		userIDs = []int64{contextUserID(r)}
	}

	for _, uid := range userIDs {
		db.Exec("INSERT OR IGNORE INTO device_users (device_key, user_id) VALUES (?, ?)", device.DeviceKey, uid)
	}

	device.Users = getDeviceUsers(device.DeviceKey)
	json.NewEncoder(w).Encode(device)
}

// Update device handler
func updateDeviceHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	vars := mux.Vars(r)
	deviceKey := vars["device_key"]

	// Non-admin: verify device is accessible to current user
	if !isAdmin(r) {
		var count int
		err := db.QueryRow("SELECT COUNT(*) FROM device_users WHERE device_key = ? AND user_id = ?",
			deviceKey, contextUserID(r)).Scan(&count)
		if err != nil || count == 0 {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}
	}

	var device Device
	if err := json.NewDecoder(r.Body).Decode(&device); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if device.DeviceAlias == "" {
		http.Error(w, "device_alias is required", http.StatusBadRequest)
		return
	}

	_, err := db.Exec(`
		UPDATE devices
		SET device_alias = ?, device_token = ?, bark_server_url = ?, enable_forward = ?, updated_at = CURRENT_TIMESTAMP
		WHERE device_key = ?
	`, device.DeviceAlias, device.DeviceToken, device.BarkServerURL, device.EnableForward, deviceKey)
	if err != nil {
		log.Printf("Error updating device: %v", err)
		http.Error(w, "Failed to update device: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Admin can update device user assignments
	if isAdmin(r) && device.UserIDs != nil {
		db.Exec("DELETE FROM device_users WHERE device_key = ?", deviceKey)
		for _, uid := range device.UserIDs {
			db.Exec("INSERT OR IGNORE INTO device_users (device_key, user_id) VALUES (?, ?)", deviceKey, uid)
		}
	}

	updatedDevice, err := getDeviceConfig(deviceKey)
	if err != nil {
		http.Error(w, "Failed to get updated device", http.StatusInternalServerError)
		return
	}
	if updatedDevice != nil {
		updatedDevice.Users = getDeviceUsers(deviceKey)
	}
	json.NewEncoder(w).Encode(updatedDevice)
}

// Delete device handler
func deleteDeviceHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	vars := mux.Vars(r)
	deviceKey := vars["device_key"]

	// Non-admin: verify device is accessible to current user
	if !isAdmin(r) {
		var count int
		err := db.QueryRow("SELECT COUNT(*) FROM device_users WHERE device_key = ? AND user_id = ?",
			deviceKey, contextUserID(r)).Scan(&count)
		if err != nil || count == 0 {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}
	}

	// Clean up device_users before deleting device
	db.Exec("DELETE FROM device_users WHERE device_key = ?", deviceKey)

	_, err := db.Exec("DELETE FROM devices WHERE device_key = ?", deviceKey)
	if err != nil {
		log.Printf("Error deleting device: %v", err)
		http.Error(w, "Failed to delete device", http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(map[string]string{"message": "Device deleted successfully"})
}

// Test forward handler
func testForwardHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	vars := mux.Vars(r)
	deviceKey := vars["device_key"]

	// Non-admin: verify device is accessible to current user
	if !isAdmin(r) {
		var count int
		err := db.QueryRow("SELECT COUNT(*) FROM device_users WHERE device_key = ? AND user_id = ?",
			deviceKey, contextUserID(r)).Scan(&count)
		if err != nil || count == 0 {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}
	}

	device, err := getDeviceConfig(deviceKey)
	if err != nil {
		http.Error(w, "Failed to get device: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if device == nil {
		http.Error(w, "Device not found", http.StatusNotFound)
		return
	}

	if !device.EnableForward || device.DeviceToken == "" || device.BarkServerURL == "" {
		http.Error(w, "Device forwarding is not properly configured (check enable_forward, device_token, bark_server_url)", http.StatusBadRequest)
		return
	}

	testReq := PushRequest{
		DeviceKey: device.DeviceToken,
		Title:     "WebBark 转发测试",
		Body:      "转发配置正常，此消息来自 WebBark",
	}

	if err := forwardToBark(device, testReq); err != nil {
		json.NewEncoder(w).Encode(map[string]string{"status": "error", "message": err.Error()})
		return
	}

	json.NewEncoder(w).Encode(map[string]string{"status": "ok", "message": "测试通知已发送"})
}

// Delete notification handler
func deleteNotificationHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	vars := mux.Vars(r)
	id := vars["id"]

	var result sql.Result
	var err error

	if isAdmin(r) {
		result, err = db.Exec("DELETE FROM notifications WHERE id = ?", id)
	} else {
		// Non-admin: only delete notifications for their own devices
		result, err = db.Exec(`
			DELETE FROM notifications WHERE id = ? AND device_key IN (
				SELECT device_key FROM device_users WHERE user_id = ?
			)`, id, contextUserID(r))
	}

	if err != nil {
		log.Printf("Error deleting notification: %v", err)
		http.Error(w, "Failed to delete notification", http.StatusInternalServerError)
		return
	}

	rowsAffected, _ := result.RowsAffected()
	if rowsAffected == 0 {
		http.Error(w, "Notification not found", http.StatusNotFound)
		return
	}

	json.NewEncoder(w).Encode(map[string]string{"message": "Notification deleted successfully"})
}

// Delete all notifications handler
func deleteAllNotificationsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	deviceKey := r.URL.Query().Get("device_key")

	var result sql.Result
	var err error

	if isAdmin(r) {
		if deviceKey != "" {
			result, err = db.Exec("DELETE FROM notifications WHERE device_key = ?", deviceKey)
		} else {
			result, err = db.Exec("DELETE FROM notifications")
		}
	} else {
		// Non-admin: only delete for their own devices
		if deviceKey != "" {
			result, err = db.Exec(`
				DELETE FROM notifications WHERE device_key = ? AND device_key IN (
					SELECT device_key FROM device_users WHERE user_id = ?
				)`, deviceKey, contextUserID(r))
		} else {
			result, err = db.Exec(`
				DELETE FROM notifications WHERE device_key IN (
					SELECT device_key FROM device_users WHERE user_id = ?
				)`, contextUserID(r))
		}
	}

	if err != nil {
		log.Printf("Error deleting notifications: %v", err)
		http.Error(w, "Failed to delete notifications", http.StatusInternalServerError)
		return
	}

	rowsAffected, _ := result.RowsAffected()
	json.NewEncoder(w).Encode(map[string]interface{}{
		"message": "Notifications deleted successfully",
		"count":   rowsAffected,
	})
}

// Login handler
func loginHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Validate required fields
	if req.Username == "" || req.Password == "" {
		http.Error(w, "Username and password are required", http.StatusBadRequest)
		return
	}

	// Get user from database
	user, err := getUserByUsername(req.Username)
	if err != nil {
		log.Printf("Error getting user: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if user == nil {
		http.Error(w, "Invalid username or password", http.StatusUnauthorized)
		return
	}

	// Check password
	if !checkPassword(req.Password, user.PasswordHash) {
		http.Error(w, "Invalid username or password", http.StatusUnauthorized)
		return
	}

	// Generate token
	token, err := generateToken(user)
	if err != nil {
		log.Printf("Error generating token: %v", err)
		http.Error(w, "Failed to generate token", http.StatusInternalServerError)
		return
	}

	// Return token
	response := LoginResponse{
		Token:    token,
		Username: user.Username,
		Role:     user.Role,
	}
	json.NewEncoder(w).Encode(response)
}

// Verify token handler
func verifyHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	username := r.Context().Value("username").(string)

	user, err := getUserByUsername(username)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if user == nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"username":   user.Username,
		"role":       user.Role,
		"created_at": user.CreatedAt,
	})
}

// Change password handler
func changePasswordHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	username := r.Context().Value("username").(string)

	var req ChangePasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Validate required fields
	if req.OldPassword == "" || req.NewPassword == "" {
		http.Error(w, "Old password and new password are required", http.StatusBadRequest)
		return
	}

	// Get user from database
	user, err := getUserByUsername(username)
	if err != nil {
		log.Printf("Error getting user: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if user == nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}

	// Check old password
	if !checkPassword(req.OldPassword, user.PasswordHash) {
		http.Error(w, "Invalid old password", http.StatusUnauthorized)
		return
	}

	// Hash new password
	newPasswordHash, err := hashPassword(req.NewPassword)
	if err != nil {
		log.Printf("Error hashing password: %v", err)
		http.Error(w, "Failed to hash password", http.StatusInternalServerError)
		return
	}

	// Update password
	_, err = db.Exec(`
		UPDATE users
		SET password_hash = ?, updated_at = CURRENT_TIMESTAMP
		WHERE username = ?
	`, newPasswordHash, username)

	if err != nil {
		log.Printf("Error updating password: %v", err)
		http.Error(w, "Failed to update password", http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(map[string]string{
		"message": "Password updated successfully",
	})
}

// Change username handler
func changeUsernameHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	username := r.Context().Value("username").(string)

	var req ChangeUsernameRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Validate required fields
	if req.Password == "" || req.NewUsername == "" {
		http.Error(w, "Password and new username are required", http.StatusBadRequest)
		return
	}

	// Get user from database
	user, err := getUserByUsername(username)
	if err != nil {
		log.Printf("Error getting user: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if user == nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}

	// Check password
	if !checkPassword(req.Password, user.PasswordHash) {
		http.Error(w, "Invalid password", http.StatusUnauthorized)
		return
	}

	// Check if new username already exists
	existingUser, err := getUserByUsername(req.NewUsername)
	if err != nil {
		log.Printf("Error checking username: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if existingUser != nil {
		http.Error(w, "Username already exists", http.StatusConflict)
		return
	}

	// Update username
	_, err = db.Exec(`
		UPDATE users
		SET username = ?, updated_at = CURRENT_TIMESTAMP
		WHERE username = ?
	`, req.NewUsername, username)

	if err != nil {
		log.Printf("Error updating username: %v", err)
		http.Error(w, "Failed to update username", http.StatusInternalServerError)
		return
	}

	// Re-fetch user to get full struct for token generation
	updatedUser, err := getUserByUsername(req.NewUsername)
	if err != nil || updatedUser == nil {
		log.Printf("Error fetching updated user: %v", err)
		http.Error(w, "Failed to fetch updated user", http.StatusInternalServerError)
		return
	}

	// Generate new token with new username
	token, err := generateToken(updatedUser)
	if err != nil {
		log.Printf("Error generating token: %v", err)
		http.Error(w, "Failed to generate token", http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"message":  "Username updated successfully",
		"token":    token,
		"username": req.NewUsername,
	})
}

// Admin: list all users
func adminListUsersHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	rows, err := db.Query(`
		SELECT u.id, u.username, u.role, u.created_at, u.updated_at,
		       COUNT(du.device_key) as device_count
		FROM users u
		LEFT JOIN device_users du ON du.user_id = u.id
		GROUP BY u.id
		ORDER BY u.id
	`)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	type UserWithCount struct {
		User
		DeviceCount int `json:"device_count"`
	}

	users := make([]UserWithCount, 0)
	for rows.Next() {
		var u UserWithCount
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.CreatedAt, &u.UpdatedAt, &u.DeviceCount); err != nil {
			log.Printf("Error scanning user row: %v", err)
			continue
		}
		users = append(users, u)
	}

	json.NewEncoder(w).Encode(users)
}

// Admin: create a new user
func adminCreateUserHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	var req CreateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if req.Username == "" || req.Password == "" {
		http.Error(w, "Username and password are required", http.StatusBadRequest)
		return
	}

	// Default role to 'user' if not specified
	if req.Role == "" {
		req.Role = "user"
	}
	if req.Role != "admin" && req.Role != "user" {
		http.Error(w, "Role must be 'admin' or 'user'", http.StatusBadRequest)
		return
	}

	// Check username availability
	existing, err := getUserByUsername(req.Username)
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}
	if existing != nil {
		http.Error(w, "Username already exists", http.StatusConflict)
		return
	}

	passwordHash, err := hashPassword(req.Password)
	if err != nil {
		http.Error(w, "Failed to hash password", http.StatusInternalServerError)
		return
	}

	result, err := db.Exec(`
		INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)
	`, req.Username, passwordHash, req.Role)
	if err != nil {
		log.Printf("Error creating user: %v", err)
		http.Error(w, "Failed to create user: "+err.Error(), http.StatusInternalServerError)
		return
	}

	id, _ := result.LastInsertId()
	user := User{ID: id, Username: req.Username, Role: req.Role}
	json.NewEncoder(w).Encode(user)
}

// Admin: update a user (change role and/or reset password)
func adminUpdateUserHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	vars := mux.Vars(r)
	idStr := vars["id"]

	var targetID int64
	fmt.Sscanf(idStr, "%d", &targetID)

	var req UpdateUserRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Prevent admin from changing their own role
	if targetID == contextUserID(r) && req.Role != "" {
		http.Error(w, "Cannot change your own role", http.StatusBadRequest)
		return
	}

	if req.Role != "" && req.Role != "admin" && req.Role != "user" {
		http.Error(w, "Role must be 'admin' or 'user'", http.StatusBadRequest)
		return
	}

	if req.Role != "" && req.NewPassword != "" {
		passwordHash, err := hashPassword(req.NewPassword)
		if err != nil {
			http.Error(w, "Failed to hash password", http.StatusInternalServerError)
			return
		}
		_, err = db.Exec(`
			UPDATE users SET role = ?, password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
		`, req.Role, passwordHash, targetID)
		if err != nil {
			http.Error(w, "Failed to update user: "+err.Error(), http.StatusInternalServerError)
			return
		}
	} else if req.Role != "" {
		_, err := db.Exec(`
			UPDATE users SET role = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
		`, req.Role, targetID)
		if err != nil {
			http.Error(w, "Failed to update user: "+err.Error(), http.StatusInternalServerError)
			return
		}
	} else if req.NewPassword != "" {
		passwordHash, err := hashPassword(req.NewPassword)
		if err != nil {
			http.Error(w, "Failed to hash password", http.StatusInternalServerError)
			return
		}
		_, err = db.Exec(`
			UPDATE users SET password_hash = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
		`, passwordHash, targetID)
		if err != nil {
			http.Error(w, "Failed to update user: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}

	json.NewEncoder(w).Encode(map[string]string{"message": "User updated successfully"})
}

// Admin: delete a user
func adminDeleteUserHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	vars := mux.Vars(r)
	idStr := vars["id"]

	var targetID int64
	fmt.Sscanf(idStr, "%d", &targetID)

	// Can't delete self
	if targetID == contextUserID(r) {
		http.Error(w, "Cannot delete your own account", http.StatusBadRequest)
		return
	}

	// Check at least 1 admin remains
	var targetRole string
	err := db.QueryRow("SELECT role FROM users WHERE id = ?", targetID).Scan(&targetRole)
	if err == sql.ErrNoRows {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	if targetRole == "admin" {
		var adminCount int
		db.QueryRow("SELECT COUNT(*) FROM users WHERE role = 'admin'").Scan(&adminCount)
		if adminCount <= 1 {
			http.Error(w, "Cannot delete the last admin user", http.StatusBadRequest)
			return
		}
	}

	// Remove user from all device_users entries (don't delete devices)
	db.Exec("DELETE FROM device_users WHERE user_id = ?", targetID)

	_, err = db.Exec("DELETE FROM users WHERE id = ?", targetID)
	if err != nil {
		log.Printf("Error deleting user: %v", err)
		http.Error(w, "Failed to delete user: "+err.Error(), http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(map[string]string{"message": "User deleted successfully"})
}

func main() {
	// Initialize JWT secret
	initJWTSecret()

	// Initialize IP whitelist
	initIPWhitelist()

	if err := initDB(); err != nil {
		log.Fatal("Failed to initialize database:", err)
	}
	defer db.Close()

	r := mux.NewRouter()

	// Public endpoints - Bark v2 compatible (NO IP RESTRICTION)
	r.HandleFunc("/push", pushHandler).Methods("POST", "OPTIONS")
	r.HandleFunc("/ping", pingHandler).Methods("GET")
	r.HandleFunc("/healthz", healthzHandler).Methods("GET")
	r.HandleFunc("/info", infoHandler).Methods("GET")

	// Protected auth endpoints with IP restriction
	authRouter := r.PathPrefix("/api/auth").Subrouter()
	authRouter.Use(ipWhitelistMiddleware) // Apply IP restriction
	authRouter.HandleFunc("/login", loginHandler).Methods("POST", "OPTIONS")

	// Protected auth endpoints with both IP and JWT auth
	authRouterSecured := authRouter.NewRoute().Subrouter()
	authRouterSecured.Use(authMiddleware)
	authRouterSecured.HandleFunc("/verify", verifyHandler).Methods("GET")
	authRouterSecured.HandleFunc("/change-password", changePasswordHandler).Methods("POST", "OPTIONS")
	authRouterSecured.HandleFunc("/change-username", changeUsernameHandler).Methods("POST", "OPTIONS")

	// Protected WebBark specific endpoints with IP and JWT auth
	protectedAPI := r.PathPrefix("/api").Subrouter()
	protectedAPI.Use(ipWhitelistMiddleware) // Apply IP restriction
	protectedAPI.Use(authMiddleware)        // Apply JWT auth
	protectedAPI.HandleFunc("/notifications", getNotificationsHandler).Methods("GET")
	protectedAPI.HandleFunc("/notifications/{id}", deleteNotificationHandler).Methods("DELETE")
	protectedAPI.HandleFunc("/notifications", deleteAllNotificationsHandler).Methods("DELETE")
	protectedAPI.HandleFunc("/stats", getStatsHandler).Methods("GET")

	// Protected device management endpoints
	protectedAPI.HandleFunc("/devices", getDevicesHandler).Methods("GET")
	protectedAPI.HandleFunc("/devices", createDeviceHandler).Methods("POST")
	protectedAPI.HandleFunc("/devices/{device_key}", updateDeviceHandler).Methods("PUT")
	protectedAPI.HandleFunc("/devices/{device_key}", deleteDeviceHandler).Methods("DELETE")
	protectedAPI.HandleFunc("/devices/{device_key}/test", testForwardHandler).Methods("POST")

	// Admin-only routes
	adminAPI := r.PathPrefix("/api/admin").Subrouter()
	adminAPI.Use(ipWhitelistMiddleware)
	adminAPI.Use(authMiddleware)
	adminAPI.Use(adminMiddleware)
	adminAPI.HandleFunc("/users", adminListUsersHandler).Methods("GET")
	adminAPI.HandleFunc("/users", adminCreateUserHandler).Methods("POST")
	adminAPI.HandleFunc("/users/{id}", adminUpdateUserHandler).Methods("PUT")
	adminAPI.HandleFunc("/users/{id}", adminDeleteUserHandler).Methods("DELETE")

	// Serve static files with IP restriction
	// Use embedded files
	webContent, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Fatal("Failed to load embedded web files:", err)
	}

	staticFiles := r.PathPrefix("/").Subrouter()
	staticFiles.Use(ipWhitelistMiddleware)
	staticFiles.PathPrefix("/").Handler(http.FileServer(http.FS(webContent)))

	// Enable CORS
	handler := enableCORS(r)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	// Check for TLS configuration
	tlsCert := os.Getenv("TLS_CERT")
	tlsKey := os.Getenv("TLS_KEY")

	addr := ":" + port

	if tlsCert != "" && tlsKey != "" {
		// Start HTTPS server
		log.Printf("WebBark HTTPS server starting on port %s...", port)
		log.Printf("Using TLS certificate: %s", tlsCert)
		log.Fatal(http.ListenAndServeTLS(addr, tlsCert, tlsKey, handler))
	} else {
		// Start HTTP server
		log.Printf("WebBark HTTP server starting on port %s...", port)
		if tlsCert != "" || tlsKey != "" {
			log.Printf("WARNING: TLS_CERT and TLS_KEY must both be set to enable HTTPS")
		}
		log.Fatal(http.ListenAndServe(addr, handler))
	}
}
