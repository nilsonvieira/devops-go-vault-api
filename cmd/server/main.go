package main

import (
	"devops-go-vault-api/config"
	"devops-go-vault-api/internal/handler"
	"log"
	"net/http"

	"github.com/gorilla/mux"
)

func main() {
	config.LoadConfig()

	router := mux.NewRouter()
	router.HandleFunc("/sendVault", handler.StoreHandler).Methods("POST")
	router.HandleFunc("/convert", handler.ConvertHandler).Methods("POST")
	router.HandleFunc("/decSecret", handler.DecryptSecretHandler).Methods("POST")
	router.HandleFunc("/generate", handler.GenerateHandler).Methods("POST")
	router.HandleFunc("/deleteSecret", handler.DeleteSecretHandler).Methods("DELETE")
	router.HandleFunc("/jsonToVaultJson", handler.GenerateSecretHandler).Methods("POST")
	router.HandleFunc("/updatePassword", handler.UpdatePasswordHandler).Methods("POST")
	router.HandleFunc("/createUserStructure", handler.CreateUserStructureHandler).Methods("POST")
	router.HandleFunc("/listUsersPermissions", handler.ListUsersPermissionsHandler).Methods("GET")
	router.HandleFunc("/listUsersPermissionsTable", handler.ListUsersPermissionsTableHandler).Methods("GET")
	router.HandleFunc("/searchKey", handler.SearchKeyHandler).Methods("GET", "POST")
	router.HandleFunc("/searchPath", handler.SearchPathHandler).Methods("GET", "POST")
	router.HandleFunc("/searchValue", handler.SearchValueHandler).Methods("GET", "POST")

	log.Printf("Iniciando servidor na porta 8080...")
	log.Fatal(http.ListenAndServe(":8080", router))
}
