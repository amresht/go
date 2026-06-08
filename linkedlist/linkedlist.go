package linkedlist

import (
	"fmt"
)

type Node struct {
	Info interface{}
	Next *Node
}

type List struct{
	Head *Node
}

func (myList *List) Append (d interface{}) {
	newNode := &Node{Info: d, Next:nil}
	if myList.Head == nil {
		myList.Head = newNode
	} else {
		current := myList.Head
		for current.Next != nil{
			current  = current.Next
		}
		current.Next  = newNode
	}
}

func PrintList (myList *List) {
	current := myList.Head
	for current != nil {
		fmt.Printf ("-> %v", current.Info)
		current  = current.Next
	}
}
