package linkedlist

import (
	"fmt"
)

type Node struct {
	Info interface{}
	Next *Node
}

type List struct {
	Head *Node
}

func (myList *List) Append(d interface{}) {
	newNode := &Node{Info: d, Next: nil}
	if myList.Head == nil {
		myList.Head = newNode
	} else {
		current := myList.Head
		for current.Next != nil {
			current = current.Next
		}
		current.Next = newNode
	}
}

func (myList *List) PrintList() {
	current := myList.Head
	for current != nil {
		fmt.Printf("-> %v", current.Info)
		current = current.Next
	}
	fmt.Println()
}

func (myList *List) ToSlice() []interface{} {
	var result []interface{}
	current := myList.Head
	for current != nil {
		result = append(result, current.Info)
		current = current.Next
	}
	return result
}
