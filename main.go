package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ---------------------------
// Structures
// ---------------------------

type User struct {
	CustomerID string `json:"customer_id"`
	APIKey     string `json:"api_key"`
	Status     string `json:"status"` // Active / Revoked
	IssuedAt   int64  `json:"issued_at"`
	ExpiresAt  int64  `json:"expires_at"`
}

type Users struct {
	Users []User `json:"users"`
}

// ---------------------------
// Constants
// ---------------------------

var (
	dataFile      = "users.json"
	jwtSecret     = []byte("ReplaceThisWithAStrongSecretKey")
	jwtExpiryTime = time.Hour * 24      // 24h
	apiKeyExpiry  = time.Hour * 24 * 90 // 90 days
)

// ---------------------------
// Helper Functions
// ---------------------------

// Load users from local JSON file
func loadUsers() (Users, error) {
	var users Users
	if _, err := os.Stat(dataFile); os.IsNotExist(err) {
		return users, nil
	}
	data, err := os.ReadFile(dataFile)
	if err != nil {
		return users, err
	}
	err = json.Unmarshal(data, &users)
	return users, err
}

// Save users to local JSON file
func saveUsers(users Users) error {
	data, err := json.MarshalIndent(users, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(dataFile, data, 0644)
}

// ---------------------------
// API Key Generation
// ---------------------------

func generateAPIKey() (string, error) {
	b := make([]byte, 32) // 256-bit key
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ---------------------------
// API Key Management
// ---------------------------

func createUser(customerID string) (User, error) {
	users, _ := loadUsers()
	key, err := generateAPIKey()
	if err != nil {
		return User{}, err
	}
	now := time.Now().Unix()
	user := User{
		CustomerID: customerID,
		APIKey:     key,
		Status:     "Active",
		IssuedAt:   now,
		ExpiresAt:  now + int64(apiKeyExpiry.Seconds()),
	}
	users.Users = append(users.Users, user)
	saveUsers(users)
	return user, nil
}

func validateAPIKey(apiKey string) (User, error) {
	users, _ := loadUsers()
	now := time.Now().Unix()
	for _, user := range users.Users {
		if user.APIKey == apiKey {
			if user.Status != "Active" {
				return User{}, errors.New("key revoked")
			}
			if now > user.ExpiresAt {
				return User{}, errors.New("key expired")
			}
			return user, nil
		}
	}
	return User{}, errors.New("key not found")
}

// ---------------------------
// JWT Issuing & Validation
// ---------------------------

func issueJWT(user User) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"customer_id": user.CustomerID,
		"exp":         time.Now().Add(jwtExpiryTime).Unix(),
	})
	return token.SignedString(jwtSecret)
}

func validateJWT(tokenString string) (string, error) {
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		// Ensure signing method
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return jwtSecret, nil
	})
	if err != nil {
		return "", err
	}
	if claims, ok := token.Claims.(jwt.MapClaims); ok && token.Valid {
		if cid, ok := claims["customer_id"].(string); ok {
			return cid, nil
		}
	}
	return "", errors.New("invalid token claims")
}

// ---------------------------
// Example Usage
// ---------------------------

func main() {
	// 1. Create a new user + API key
	user, _ := createUser("customer123")
	fmt.Println("Generated API Key:", user.APIKey)

	// 2. Validate API key
	validatedUser, err := validateAPIKey(user.APIKey)
	if err != nil {
		fmt.Println("API Key Validation Error:", err)
		return
	}
	fmt.Println("API Key Validated for Customer:", validatedUser.CustomerID)

	// 3. Issue JWT
	jwtToken, _ := issueJWT(validatedUser)
	fmt.Println("Issued JWT:", jwtToken)

	// 4. Validate JWT
	customerID, err := validateJWT(jwtToken)
	if err != nil {
		fmt.Println("JWT Validation Error:", err)
		return
	}
	fmt.Println("JWT Valid for Customer:", customerID)
}
