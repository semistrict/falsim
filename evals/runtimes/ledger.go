package main

import "fmt"

var Balance = 300

//go:noinline
func credit(amount int) {
	Balance += amount
	fmt.Println("credit", Balance)
}

func main() {
	credit(25)
	credit(50)
}
