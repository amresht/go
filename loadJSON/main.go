package main

import (
	"fmt"
	"strings"
)

type Album struct {
	ID     int64
	Title  string
	Artist string
	Price  float32
}

func main() {
	// Capture connection properties.

	varConfig := MyLoadJSON()

	fmt.Println("Apps Log path:     " + varConfig.AppLogPath)
	fmt.Println("DB Username:       " + varConfig.DBConn.DbUsername)
	if len(varConfig.CloudProviders) > 0 {
		fmt.Println("Cloud API Binary:  " + varConfig.CloudProviders[0].Machine.CloudAPIBin)
	}

	for i := 0; i < len(varConfig.CloudProviders); i++ {
		fmt.Println("NAME:            " + varConfig.CloudProviders[i].Name)
		fmt.Println("Resource Group:    " + varConfig.CloudProviders[i].ResourceGroup)
	}

	if len(varConfig.Consumers) > 0 {
		fmt.Println("Consumers:         " + strings.Join(varConfig.Consumers, ", "))
	}

	return
}
