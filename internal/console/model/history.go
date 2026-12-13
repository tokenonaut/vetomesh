package model

import (
	"slices"
	"sort"
)

// HistoryPage lists the newest reports first. A zero cursor ends traversal.
type HistoryPage struct {
	History    []Summary `json:"history"`
	NextBefore int64     `json:"nextBefore"`
}

// Page reads validated summaries in ascending order and returns independent
// data. New revisions cannot displace an older page below its exclusive cursor.
func Page(history []Summary, before int64, limit int) HistoryPage {
	end := len(history)
	if before > 0 {
		end = sort.Search(end, func(i int) bool { return history[i].Revision >= before })
	}
	start := max(0, end-limit)
	page := HistoryPage{History: make([]Summary, end-start)}
	for i := range page.History {
		x := history[end-1-i]
		x.Gaps = slices.Clone(x.Gaps)
		page.History[i] = x
	}
	if start > 0 && start < end {
		page.NextBefore = history[start].Revision
	}
	return page
}
