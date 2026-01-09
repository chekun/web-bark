package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gorilla/mux"
	_ "github.com/mattn/go-sqlite3"
)

// PushRequest represents the Bark v2 API push request
type PushRequest struct {
	DeviceKey  string   `json:"device_key"`
	DeviceKeys []string `json:"device_keys"`
	Body       string   `json:"body"`
	Title      string   `json:"title"`
	Subtitle   string   `json:"subtitle"`
	Badge      *int     `json:"badge"`
	Sound      string   `json:"sound"`
	Icon       string   `json:"icon"`
	Group      string   `json:"group"`
	Level      string   `json:"level"`
	Volume     string   `json:"volume"`
	Call       string   `json:"call"`
	AutoCopy   string   `json:"autoCopy"`
	Copy       string   `json:"copy"`
	URL        string   `json:"url"`
	Action     string   `json:"action"`
	Ciphertext string   `json:"ciphertext"`
	IsArchive  string   `json:"isArchive"`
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

// Device represents a device configuration
type Device struct {
	ID              int64  `json:"id"`
	DeviceKey       string `json:"device_key"`
	DeviceAlias     string `json:"device_alias"`
	DeviceToken     string `json:"device_token"`
	BarkServerURL   string `json:"bark_server_url"`
	EnableForward   bool   `json:"enable_forward"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

var db *sql.DB

func initDB() error {
	var err error
	db, err = sql.Open("sqlite3", "./webbark.db")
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
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);`

	_, err = db.Exec(createDevicesTableSQL)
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
	return err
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
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusOK)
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

	// Total notifications
	var total int
	db.QueryRow("SELECT COUNT(*) FROM notifications").Scan(&total)
	stats["total"] = total

	// Notifications by device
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

	// Recent 24 hours
	var recent24h int
	db.QueryRow("SELECT COUNT(*) FROM notifications WHERE created_at >= datetime('now', '-1 day')").Scan(&recent24h)
	stats["recent_24h"] = recent24h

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

	rows, err := db.Query(`
		SELECT id, device_key, device_alias, device_token, bark_server_url, enable_forward, created_at, updated_at
		FROM devices
		ORDER BY created_at DESC
	`)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	devices := make([]Device, 0)
	for rows.Next() {
		var d Device
		err := rows.Scan(&d.ID, &d.DeviceKey, &d.DeviceAlias, &d.DeviceToken, &d.BarkServerURL, &d.EnableForward, &d.CreatedAt, &d.UpdatedAt)
		if err != nil {
			log.Printf("Error scanning device row: %v", err)
			continue
		}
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

	// Validate required fields
	if device.DeviceKey == "" || device.DeviceAlias == "" {
		http.Error(w, "device_key and device_alias are required", http.StatusBadRequest)
		return
	}

	// Insert device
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

	json.NewEncoder(w).Encode(device)
}

// Update device handler
func updateDeviceHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	vars := mux.Vars(r)
	deviceKey := vars["device_key"]

	var device Device
	if err := json.NewDecoder(r.Body).Decode(&device); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	// Validate required fields
	if device.DeviceAlias == "" {
		http.Error(w, "device_alias is required", http.StatusBadRequest)
		return
	}

	// Update device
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

	// Get updated device
	updatedDevice, err := getDeviceConfig(deviceKey)
	if err != nil {
		http.Error(w, "Failed to get updated device", http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(updatedDevice)
}

// Delete device handler
func deleteDeviceHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	vars := mux.Vars(r)
	deviceKey := vars["device_key"]

	_, err := db.Exec("DELETE FROM devices WHERE device_key = ?", deviceKey)
	if err != nil {
		log.Printf("Error deleting device: %v", err)
		http.Error(w, "Failed to delete device", http.StatusInternalServerError)
		return
	}

	json.NewEncoder(w).Encode(map[string]string{"message": "Device deleted successfully"})
}

// Delete notification handler
func deleteNotificationHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	vars := mux.Vars(r)
	id := vars["id"]

	result, err := db.Exec("DELETE FROM notifications WHERE id = ?", id)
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

	if deviceKey != "" {
		result, err = db.Exec("DELETE FROM notifications WHERE device_key = ?", deviceKey)
	} else {
		result, err = db.Exec("DELETE FROM notifications")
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

func main() {
	if err := initDB(); err != nil {
		log.Fatal("Failed to initialize database:", err)
	}
	defer db.Close()

	r := mux.NewRouter()

	// Bark v2 compatible endpoints
	r.HandleFunc("/push", pushHandler).Methods("POST", "OPTIONS")
	r.HandleFunc("/ping", pingHandler).Methods("GET")
	r.HandleFunc("/healthz", healthzHandler).Methods("GET")
	r.HandleFunc("/info", infoHandler).Methods("GET")

	// WebBark specific endpoints
	r.HandleFunc("/api/notifications", getNotificationsHandler).Methods("GET")
	r.HandleFunc("/api/notifications/{id}", deleteNotificationHandler).Methods("DELETE")
	r.HandleFunc("/api/notifications", deleteAllNotificationsHandler).Methods("DELETE")
	r.HandleFunc("/api/stats", getStatsHandler).Methods("GET")

	// Device management endpoints
	r.HandleFunc("/api/devices", getDevicesHandler).Methods("GET")
	r.HandleFunc("/api/devices", createDeviceHandler).Methods("POST")
	r.HandleFunc("/api/devices/{device_key}", updateDeviceHandler).Methods("PUT")
	r.HandleFunc("/api/devices/{device_key}", deleteDeviceHandler).Methods("DELETE")

	// Serve static files
	r.PathPrefix("/").Handler(http.FileServer(http.Dir("./web")))

	// Enable CORS
	handler := enableCORS(r)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	log.Printf("WebBark server starting on port %s...", port)
	log.Fatal(http.ListenAndServe(":"+port, handler))
}
