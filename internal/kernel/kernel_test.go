package kernel

import (
	"reflect"
	"testing"

	"github.com/cedar2025/xboard-node/internal/model"
)

func TestUserDiffUUIDRotation(t *testing.T) {
	old := []model.UserSpec{{ID: 1, UUID: "old"}, {ID: 2, UUID: "stable"}, {ID: 3, UUID: "removed"}}
	next := []model.UserSpec{{ID: 1, UUID: "new"}, {ID: 2, UUID: "stable", SpeedLimit: 10}, {ID: 4, UUID: "added"}}
	added, removed := UserDiff(old, next)
	if !reflect.DeepEqual(added, []model.UserSpec{next[0], next[2]}) {
		t.Fatalf("added = %v", added)
	}
	if !reflect.DeepEqual(removed, []model.UserSpec{old[0], old[2]}) {
		t.Fatalf("removed = %v", removed)
	}
}
