package levelcheck

import (
	"slices"
	"testing"

	"github.com/powerman/lint-sensitive/internal/vibecode/sensitive"
)

func TestLevelCheck(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cls  sensitive.TypeClass
		want requires
	}{
		{
			name: "bare_type",
			cls:  sensitive.TypeClass{},
			want: requires{},
		},
		{
			name: "fmt_Formatter",
			cls:  sensitive.TypeClass{FmtFormatter: true},
			want: requires{
				formatSafe:   true,
				goStringSafe: true,
				stringSafe:   true,
			},
		},
		{
			name: "fmt_Stringer",
			cls:  sensitive.TypeClass{FmtStringer: true},
			want: requires{
				stringSafe: true,
			},
		},
		{
			name: "fmt_GoStringer",
			cls:  sensitive.TypeClass{FmtGoStringer: true},
			want: requires{
				goStringSafe: true,
			},
		},
		{
			name: "json_Marshaler",
			cls:  sensitive.TypeClass{JSONMarshaler: true},
			want: requires{
				marshalJSONSafe: true,
			},
		},
		{
			name: "text_Marshaler",
			cls:  sensitive.TypeClass{TextMarshaler: true},
			want: requires{
				marshalJSONSafe: true,
				marshalTextSafe: true,
			},
		},
		{
			name: "structurally_safe",
			cls:  sensitive.TypeClass{StructurallySafe: true},
			want: requires{
				formatSafe:   true,
				goStringSafe: true,
				stringSafe:   true,
			},
		},
		{
			name: "opaque",
			cls:  sensitive.TypeClass{Opaque: true},
			want: requires{
				marshalJSONSafe: true,
			},
		},
		{
			name: "opaque_Stringer",
			cls:  sensitive.TypeClass{Opaque: true, FmtStringer: true},
			want: requires{
				marshalJSONSafe: true,
				marshalTextSafe: true,
				stringSafe:      true,
			},
		},
		{
			name: "opaque_structurally_safe",
			cls:  sensitive.TypeClass{Opaque: true, StructurallySafe: true},
			want: requires{
				marshalJSONSafe: true,
				marshalTextSafe: true,
				formatSafe:      true,
				goStringSafe:    true,
				stringSafe:      true,
			},
		},
		{
			name: "opaque_GoStringer",
			cls:  sensitive.TypeClass{Opaque: true, FmtGoStringer: true},
			want: requires{
				marshalJSONSafe: true,
				goStringSafe:    true,
			},
		},
		{
			name: "Stringer_and_GoStringer",
			cls: sensitive.TypeClass{
				FmtStringer:   true,
				FmtGoStringer: true,
			},
			want: requires{
				goStringSafe: true,
				stringSafe:   true,
			},
		},
		{
			name: "all_true",
			cls: sensitive.TypeClass{
				FmtFormatter:     true,
				FmtStringer:      true,
				FmtGoStringer:    true,
				JSONMarshaler:    true,
				TextMarshaler:    true,
				StructurallySafe: true,
			},
			want: requires{
				marshalJSONSafe: true,
				marshalTextSafe: true,
				formatSafe:      true,
				goStringSafe:    true,
				stringSafe:      true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := levelCheck(tt.cls, false)
			if got != tt.want {
				t.Errorf("levelCheck(%+v) =\n  %+v\nwant:\n  %+v", tt.cls, got, tt.want)
			}
		})
	}
}

// TestLevelCheckViaPointer verifies that methods which only *T has count
// for a type used only as *T, and do not count for a T value.
func TestLevelCheckViaPointer(t *testing.T) {
	t.Parallel()

	cls := sensitive.TypeClass{PtrOnly: map[string]bool{sensitive.MethodString: true, sensitive.MethodMarshalText: true}}

	if got := levelCheck(cls, false); got != (requires{}) {
		t.Errorf("levelCheck(%+v, false) = %+v, want nothing satisfied", cls, got)
	}
	want := requires{marshalJSONSafe: true, marshalTextSafe: true, stringSafe: true}
	if got := levelCheck(cls, true); got != want {
		t.Errorf("levelCheck(%+v, true) = %+v, want %+v", cls, got, want)
	}
}

// TestLevelCheckOpaqueViaPointer verifies that a pointer-only String
// makes an opaque struct text-marshal safe only for the pointer form.
func TestLevelCheckOpaqueViaPointer(t *testing.T) {
	t.Parallel()

	cls := sensitive.TypeClass{Opaque: true, PtrOnly: map[string]bool{sensitive.MethodString: true}}

	want := requires{marshalJSONSafe: true}
	if got := levelCheck(cls, false); got != want {
		t.Errorf("levelCheck(%+v, false) = %+v, want %+v", cls, got, want)
	}
	want = requires{marshalJSONSafe: true, marshalTextSafe: true, stringSafe: true}
	if got := levelCheck(cls, true); got != want {
		t.Errorf("levelCheck(%+v, true) = %+v, want %+v", cls, got, want)
	}
}

// TestRevealingSurfaces verifies which surfaces a revealing method fails.
func TestRevealingSurfaces(t *testing.T) {
	t.Parallel()

	tests := []struct {
		method string
		want   []string // Names of the failed surfaces.
	}{
		{sensitive.MethodMarshalJSON, []string{"JSON marshal safety"}},
		{sensitive.MethodMarshalText, []string{"JSON marshal safety", "text marshal safety"}},
		{sensitive.MethodString, []string{"text marshal safety", "String-level safety"}},
		{sensitive.MethodGoString, []string{"GoString-level safety"}},
		{
			sensitive.MethodFormat,
			[]string{
				"text marshal safety", "format-level safety",
				"GoString-level safety", "String-level safety",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			t.Parallel()

			revealing := map[string]bool{tt.method: true}
			var got []string
			for _, d := range surfaces(requires{}, requires{}) {
				if revealingServing(revealing, d.servedBy) != "" {
					got = append(got, d.name)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("surfaces failed by %s = %v, want %v", tt.method, got, tt.want)
			}
		})
	}
}
