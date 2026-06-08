package linkedlist

import (
	"testing"
)

func TestAppend(t *testing.T) {
	list := &List{}
	
	if list.Head != nil {
		t.Errorf("Expected head to be nil, got %v", list.Head)
	}

	list.Append(10)
	if list.Head == nil {
		t.Fatalf("Expected head to not be nil")
	}
	if list.Head.Info != 10 {
		t.Errorf("Expected info to be 10, got %v", list.Head.Info)
	}

	list.Append(20)
	if list.Head.Next == nil {
		t.Fatalf("Expected second node to not be nil")
	}
	if list.Head.Next.Info != 20 {
		t.Errorf("Expected second info to be 20, got %v", list.Head.Next.Info)
	}
}
