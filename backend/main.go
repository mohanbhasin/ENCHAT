package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

var db *gorm.DB
r := gin.Default()

// Serve static files
r.Static("/", "./frontend")

// API routes
api := r.Group("/api")
{
    api.GET("/users", getUsers)
    api.POST("/messages", postMessage)
    // ...
}

r.Run("0.0.0.0:" + os.Getenv("PORT"))

// User represents the user model
type User struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	Username  string    `json:"username" gorm:"uniqueIndex;not null"`
	Email     string    `json:"email" gorm:"uniqueIndex;not null"`
	Password  string    `json:"-" gorm:"not null"` // "-" means don't include in JSON
	CreatedAt time.Time `json:"created_at"`
}

// Admin represents the admin model
type Admin struct {
	ID       uint   `json:"id" gorm:"primaryKey"`
	Username string `json:"username" gorm:"uniqueIndex;not null"`
	Password string `json:"-" gorm:"not null"`
}

// FileUpload represents the file upload model
type FileUpload struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	UserID    uint      `json:"user_id"`
	Filename  string    `json:"filename"`
	Path      string    `json:"path"`
	URL       string    `json:"url"`
	CreatedAt time.Time `json:"created_at"`
}

// Message represents a chat message
type Message struct {
	ID        uint      `json:"id" gorm:"primaryKey"`
	FromID    uint      `json:"from_id"`
	ToID      uint      `json:"to_id"`
	Content   string    `json:"content"`
	FileURL   string    `json:"file_url,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

var (
	// WebSocket connections map
	clients      = make(map[uint]*websocket.Conn)
	clientsMutex sync.RWMutex
	upgrader     = websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool {
			return true // Allow all origins in development
		},
	}
)

// WebSocket message structure
type WSMessage struct {
	Type    string      `json:"type"`
	Content interface{} `json:"content"`
}

func initDB() error {
	var err error
	db, err = gorm.Open(sqlite.Open("enchat.db"), &gorm.Config{})
	if err != nil {
		return err
	}

	// Auto migrate models including Message
	if err := db.AutoMigrate(&User{}, &Admin{}, &FileUpload{}, &Message{}); err != nil {
		return err
	}

	// Create uploads directory if it doesn't exist
	if err := os.MkdirAll("uploads", 0755); err != nil {
		return err
	}

	// Create default admin if it doesn't exist
	var adminCount int64
	db.Model(&Admin{}).Count(&adminCount)
	if adminCount == 0 {
		hashedPassword, err := bcrypt.GenerateFromPassword([]byte("admin123"), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		admin := Admin{
			Username: "admin",
			Password: string(hashedPassword),
		}
		if err := db.Create(&admin).Error; err != nil {
			return err
		}
		log.Println("Default admin created. Username: admin, Password: admin123")
	}

	return nil
}

func register(c *gin.Context) {
	var input struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}

	if err := c.BindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid input format"})
		return
	}

	// Basic validation
	input.Username = strings.TrimSpace(input.Username)
	input.Password = strings.TrimSpace(input.Password)
	input.Email = strings.TrimSpace(input.Email)

	if input.Username == "" || input.Password == "" || input.Email == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Username, email and password are required"})
		return
	}

	if len(input.Password) < 6 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Password must be at least 6 characters"})
		return
	}

	// Check if username already exists
	var existingUser User
	if result := db.Where("username = ? OR email = ?", input.Username, input.Email).First(&existingUser); result.Error == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Username or email already exists"})
		return
	}

	// Hash password
	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(input.Password), bcrypt.DefaultCost)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to process password"})
		return
	}

	user := User{
		Username:  input.Username,
		Email:     input.Email,
		Password:  string(hashedPassword),
		CreatedAt: time.Now(),
	}

	if err := db.Create(&user).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create user"})
		return
	}

	// Don't return the password in the response
	c.JSON(http.StatusOK, gin.H{
		"message": "Registration successful",
		"user": gin.H{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
		},
	})
}

func login(c *gin.Context) {
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}

	if err := c.BindJSON(&input); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid input format"})
		return
	}

	// Basic validation
	input.Username = strings.TrimSpace(input.Username)
	input.Password = strings.TrimSpace(input.Password)

	if input.Username == "" || input.Password == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Username and password are required"})
		return
	}

	var user User
	if err := db.Where("username = ?", input.Username).First(&user).Error; err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid username or password"})
		return
	}

	// Check password
	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(input.Password)); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid username or password"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "Login successful",
		"user": gin.H{
			"id":       user.ID,
			"username": user.Username,
			"email":    user.Email,
		},
	})
}

// Admin middleware
func adminAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		username := c.GetHeader("Admin-Username")
		password := c.GetHeader("Admin-Password")

		if username == "" || password == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Admin credentials required"})
			c.Abort()
			return
		}

		var admin Admin
		if err := db.Where("username = ?", username).First(&admin).Error; err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid admin credentials"})
			c.Abort()
			return
		}

		if err := bcrypt.CompareHashAndPassword([]byte(admin.Password), []byte(password)); err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid admin credentials"})
			c.Abort()
			return
		}

		c.Next()
	}
}

func getAllUsers(c *gin.Context) {
	var users []User
	if err := db.Find(&users).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch users"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"users": users})
}

func deleteUser(c *gin.Context) {
	userId := c.Param("id")

	if err := db.Delete(&User{}, userId).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete user"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "User deleted successfully"})
}

func uploadFile(c *gin.Context) {
	// Get user ID from query parameter
	userIDStr := c.Query("user_id")
	if userIDStr == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "User ID is required"})
		return
	}

	userID, err := parseUint(userIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}

	// Ensure uploads directory exists
	if err := os.MkdirAll("uploads", 0755); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create uploads directory"})
		return
	}

	file, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No file uploaded"})
		return
	}

	// Generate unique filename
	ext := filepath.Ext(file.Filename)
	newFilename := fmt.Sprintf("%d_%s%s", time.Now().UnixNano(), uuid.New().String(), ext)
	filePath := filepath.Join("uploads", newFilename)

	// Save file to disk
	if err := c.SaveUploadedFile(file, filePath); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to save file"})
		return
	}

	// Create file record in database
	fileUpload := FileUpload{
		UserID:    userID,
		Filename:  file.Filename,
		Path:      filePath,
		URL:       fmt.Sprintf("/uploads/%s", newFilename),
		CreatedAt: time.Now(),
	}

	if err := db.Create(&fileUpload).Error; err != nil {
		// Clean up file if database insert fails
		os.Remove(filePath)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to save file info"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "File uploaded successfully",
		"url":     fileUpload.URL,
	})
}

func handleWebSocket(c *gin.Context) {
	// Get user ID from query parameter
	userIDStr := c.Query("user_id")
	if userIDStr == "" {
		log.Printf("No user ID provided")
		return
	}

	userID, err := parseUint(userIDStr)
	if err != nil {
		log.Printf("Invalid user ID: %v", err)
		return
	}

	// Verify user exists
	var user User
	if err := db.First(&user, userID).Error; err != nil {
		log.Printf("User not found: %v", err)
		return
	}

	// Upgrade HTTP connection to WebSocket
	ws, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		log.Printf("Failed to upgrade connection: %v", err)
		return
	}
	defer ws.Close()

	// Store the connection
	clientsMutex.Lock()
	clients[userID] = ws
	clientsMutex.Unlock()

	// Remove connection when function returns
	defer func() {
		clientsMutex.Lock()
		delete(clients, userID)
		clientsMutex.Unlock()
	}()

	// Message handling loop
	for {
		var msg WSMessage
		err := ws.ReadJSON(&msg)
		if err != nil {
			log.Printf("Error reading message: %v", err)
			break
		}

		switch msg.Type {
		case "message":
			var msgContent struct {
				ToID    uint   `json:"to_id"`
				Content string `json:"content"`
				FileURL string `json:"file_url,omitempty"`
			}
			data, _ := json.Marshal(msg.Content)
			json.Unmarshal(data, &msgContent)

			// Validate message content
			msgContent.Content = strings.TrimSpace(msgContent.Content)
			if msgContent.Content == "" && msgContent.FileURL == "" {
				log.Printf("Empty message received, skipping")
				continue
			}

			// Save message to database
			message := Message{
				FromID:    userID,
				ToID:      msgContent.ToID,
				Content:   msgContent.Content,
				FileURL:   msgContent.FileURL,
				CreatedAt: time.Now(),
			}
			if err := db.Create(&message).Error; err != nil {
				log.Printf("Failed to save message: %v", err)
				continue
			}

			// Send to recipient if online
			clientsMutex.RLock()
			if recipient, ok := clients[msgContent.ToID]; ok {
				recipient.WriteJSON(WSMessage{
					Type:    "message",
					Content: message,
				})
			}
			clientsMutex.RUnlock()
		}
	}
}

func parseUint(s string) (uint, error) {
	val, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint(val), nil
}

func getMessages(c *gin.Context) {
	// Get user ID from query parameter
	userIDStr := c.Query("user_id")
	if userIDStr == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "User ID is required"})
		return
	}

	userID, err := parseUint(userIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid user ID"})
		return
	}

	otherID := c.Query("other_id")

	var messages []Message
	if err := db.Where(
		"(from_id = ? AND to_id = ?) OR (from_id = ? AND to_id = ?)",
		userID, otherID, otherID, userID,
	).Order("created_at asc").Find(&messages).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch messages"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"messages": messages})
}

// Search users endpoint
func searchUsers(c *gin.Context) {
	// Get search parameters
	username := c.Query("username")
	userID := c.Query("id")

	var users []User

	// Search by ID if provided
	if userID != "" {
		if err := db.Where("id = ?", userID).Find(&users).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to search users"})
			return
		}
	} else if username != "" {
		// Search by username with exact match first
		if err := db.Where("username = ?", username).Find(&users).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to search users"})
			return
		}

		// If no exact match found, try partial match
		if len(users) == 0 {
			if err := db.Where("username LIKE ?", "%"+username+"%").Find(&users).Error; err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to search users"})
				return
			}
		}
	} else {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Username or ID is required"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"users": users})
}

func main() {
	if err := initDB(); err != nil {
		log.Fatal("Database initialization failed:", err)
	}

	r := gin.Default()

	// CORS middleware
	r.Use(func(c *gin.Context) {
		c.Writer.Header().Set("Access-Control-Allow-Origin", "*")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS, PUT, DELETE")
		c.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Admin-Username, Admin-Password")
		c.Writer.Header().Set("Access-Control-Expose-Headers", "Content-Length, Content-Type")
		c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")

		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}
		c.Next()
	})

	// Public routes
	r.POST("/register", register)
	r.POST("/login", login)

	// Configure static file serving
	r.Static("/uploads", "./uploads")

	// File upload route
	r.POST("/upload", uploadFile)

	// New WebSocket and chat routes
	r.GET("/ws", func(c *gin.Context) { handleWebSocket(c) })
	r.GET("/messages", getMessages)
	r.GET("/users/search", searchUsers) // Add the new search endpoint

	// Admin routes
	admin := r.Group("/admin")
	admin.Use(adminAuth())
	{
		admin.GET("/users", getAllUsers)
		admin.DELETE("/users/:id", deleteUser)
	}

	log.Println("Server starting on http://localhost:5050")
	if err := r.Run(":5050"); err != nil {
		log.Fatal("Server failed to start:", err)
	}
}
