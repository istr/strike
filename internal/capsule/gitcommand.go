package capsule

import (
	"errors"
	"strings"
)

// GitCommandName names one of the two git transport commands a step container
// may run on an SSH peer (ADR-038 D1).
type GitCommandName string

// The two commands of the allowlist.
const (
	GitCommandNameGitUploadPack  GitCommandName = "git-upload-pack"
	GitCommandNameGitReceivePack GitCommandName = "git-receive-pack"
)

// GitCommand is an exec request the front has admitted: a git transport
// command and the one repository path it names. ParseGitCommand is the only
// way from the bytes of a container to a GitCommand, and String the only way
// from a GitCommand to a peer.
type GitCommand struct {
	Name GitCommandName
	Path string
}

// ParseGitCommand parses an exec request by the grammar of ADR-038 D1, as its
// amendments of 2026-12-20 and 2026-12-21 state it: the command name, one
// space, and the path in single quotes, with nothing before or after. The path
// is not empty, does not start with '-', and consists of the bytes 0x20 to
// 0x7E other than ' and !, the two git escapes inside the quotes. Everything
// else is an error, whose text carries no byte of s.
func ParseGitCommand(s string) (GitCommand, error) {
	name, arg, ok := strings.Cut(s, " ")
	if !ok {
		return GitCommand{}, errors.New("capsule: git command: no argument")
	}
	cmd := GitCommand{Name: GitCommandName(name)}
	switch cmd.Name {
	case GitCommandNameGitUploadPack, GitCommandNameGitReceivePack:
	default:
		return GitCommand{}, errors.New("capsule: git command: name is not on the allowlist")
	}
	if len(arg) < 2 || arg[0] != '\'' || arg[len(arg)-1] != '\'' {
		return GitCommand{}, errors.New("capsule: git command: argument is not in single quotes")
	}
	cmd.Path = arg[1 : len(arg)-1]
	if cmd.Path == "" || cmd.Path[0] == '-' {
		return GitCommand{}, errors.New("capsule: git command: path is empty or starts with a dash")
	}
	for i := range len(cmd.Path) {
		if b := cmd.Path[i]; b < 0x20 || b > 0x7e || b == '\'' || b == '!' {
			return GitCommand{}, errors.New("capsule: git command: path holds a byte outside the grammar")
		}
	}
	return cmd, nil
}

// String renders the command in the form ParseGitCommand reads.
func (c GitCommand) String() string {
	return string(c.Name) + " '" + c.Path + "'"
}
