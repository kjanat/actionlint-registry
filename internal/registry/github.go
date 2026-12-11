package registry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	ghapi "github.com/cli/go-gh/v2/pkg/api"
	"github.com/google/go-github/v93/github"
)

const GitHubAPIVersion = "2026-03-10"

type GitHub struct {
	api      *github.Client
	download *http.Client
}

func NewGitHub(token string) (*GitHub, error) {
	return newGitHub(token, http.DefaultTransport)
}

func newGitHub(token string, transport http.RoundTripper) (*GitHub, error) {
	client, err := ghapi.NewHTTPClient(ghapi.ClientOptions{
		Host: "github.com", APIHost: "api.github.com", AuthToken: token,
		Timeout: 30 * time.Second, LogIgnoreEnv: true,
		Transport: apiTransport{transport},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("GitHub API redirect refused; submit canonical repository identity")
		},
	})
	if err != nil {
		return nil, fmt.Errorf("GitHub client: %w", err)
	}
	apiClient, err := github.NewClient(github.WithHTTPClient(client))
	if err != nil {
		return nil, fmt.Errorf("GitHub API client: %w", err)
	}
	return &GitHub{api: apiClient, download: githubDownloadClient()}, nil
}

func githubDownloadClient() *http.Client {
	return &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 {
			return errors.New("too many asset redirects")
		}
		if req.URL.Scheme != "https" || req.URL.User != nil || (req.URL.Host != "github.com" && req.URL.Host != "release-assets.githubusercontent.com" && req.URL.Host != "objects.githubusercontent.com") {
			return errors.New("asset redirect outside GitHub release storage")
		}
		return nil
	}}
}

// Set the API version in the shared transport so neither SDK can override it
// with an older default. Limit response sizes before the typed SDK decodes them.
type apiTransport struct{ base http.RoundTripper }

func (t apiTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" || req.URL.User != nil {
		return nil, errors.New("API request outside api.github.com")
	}
	req = req.Clone(req.Context())
	req.Header.Set("X-GitHub-Api-Version", GitHubAPIVersion)
	resp, err := t.base.RoundTrip(req)
	if err == nil {
		resp.Body = http.MaxBytesReader(nil, resp.Body, 4<<20)
	}
	return resp, err
}

func assetURL(s Submission) string {
	return "https://github.com/" + strings.ToLower(s.Repository) + "/releases/download/" + url.PathEscape(s.Tag) + "/" + url.PathEscape(s.AssetName())
}

// Resolve establishes identity from GitHub, not from plugin-authored metadata.
func (g *GitHub) Resolve(ctx context.Context, s Submission) (Entry, *github.ReleaseAsset, error) {
	release, asset, err := g.resolvePublicationRelease(ctx, s)
	return release.Entry, asset, err
}

func (g *GitHub) resolvePublicationRelease(ctx context.Context, s Submission) (Release, *github.ReleaseAsset, error) {
	if s.Provider != "github" {
		return Release{}, nil, errors.New("GitHub provider mismatch")
	}
	if err := s.Validate(); err != nil {
		return Release{}, nil, err
	}
	owner, name, _ := strings.Cut(s.Repository, "/")
	repo, _, err := g.api.Repositories.Get(ctx, owner, name)
	if err != nil {
		return Release{}, nil, err
	}
	if repo.GetID() <= 0 || repo.GetPrivate() || !strings.EqualFold(repo.GetFullName(), s.Repository) {
		return Release{}, nil, errors.New("repository must be public with matching canonical identity")
	}
	if s.IsOCI() {
		// A digest source still belongs to a real authenticated forge tag. It
		// does not require a GitHub release or claim release immutability.
		ref, _, err := g.api.Git.GetRef(ctx, owner, name, "tags/"+s.Tag)
		if err != nil {
			return Release{}, nil, err
		}
		if ref.GetRef() != "refs/tags/"+s.Tag {
			return Release{}, nil, reject("tag identity mismatch")
		}
		commit, _, err := g.api.Repositories.GetCommit(ctx, owner, name, "refs/tags/"+s.Tag, nil)
		if err != nil {
			return Release{}, nil, err
		}
		if !commitPattern.MatchString(commit.GetSHA()) || commit.GetCommit().GetCommitter().GetDate().IsZero() {
			return Release{}, nil, reject("invalid public GitHub tag commit")
		}
		return Release{Entry: Entry{Submission: s, RepositoryID: repo.GetID(), OwnerID: repo.GetOwner().GetID(), Commit: commit.GetSHA(), URL: s.Artifact.Reference(), PublishedAt: commit.GetCommit().GetCommitter().GetDate().Time}, DefaultBranch: repo.GetDefaultBranch()}, nil, nil
	}
	release, _, err := g.api.Repositories.GetReleaseByTag(ctx, owner, name, s.Tag)
	if err != nil {
		return Release{}, nil, err
	}
	if release.GetID() <= 0 || release.GetDraft() || !release.GetImmutable() || release.GetTagName() != s.Tag || release.GetPublishedAt().IsZero() {
		return Release{}, nil, errors.New("release must be published and immutable, with matching tag")
	}
	var chosen *github.ReleaseAsset
	for _, asset := range release.Assets {
		if asset.GetName() == s.AssetName() {
			if chosen != nil {
				return Release{}, nil, errors.New("duplicate release asset")
			}
			chosen = asset
		}
	}
	if chosen.GetID() <= 0 || chosen.GetState() != "uploaded" || chosen.GetSize() <= 0 || int64(chosen.GetSize()) > MaxArtifactBytes || chosen.GetDigest() != "sha256:"+s.Digest() {
		return Release{}, nil, errors.New("asset missing, oversized, incomplete, or SHA256 disagrees with GitHub")
	}
	canonicalURL := strings.Replace(assetURL(s), strings.ToLower(s.Repository), repo.GetFullName(), 1)
	if chosen.GetBrowserDownloadURL() != assetURL(s) && chosen.GetBrowserDownloadURL() != canonicalURL {
		return Release{}, nil, errors.New("asset URL does not match submitted release")
	}
	commit, _, err := g.api.Repositories.GetCommit(ctx, owner, name, "refs/tags/"+s.Tag, nil)
	if err != nil {
		return Release{}, nil, err
	}
	if !commitPattern.MatchString(commit.GetSHA()) {
		return Release{}, nil, errors.New("invalid release commit")
	}
	return Release{Entry: Entry{Submission: s, RepositoryID: repo.GetID(), OwnerID: repo.GetOwner().GetID(), UpstreamImmutable: true, ReleaseID: release.GetID(), AssetID: chosen.GetID(), Commit: commit.GetSHA(), URL: assetURL(s), PublishedAt: release.GetPublishedAt().Time}, DefaultBranch: repo.GetDefaultBranch(), Size: int64(chosen.GetSize()), DownloadURL: chosen.GetBrowserDownloadURL()}, chosen, nil
}

func (g *GitHub) Download(ctx context.Context, s Submission, asset *github.ReleaseAsset, path string) (err error) {
	return downloadAsset(ctx, g.download, asset.GetBrowserDownloadURL(), path, s.Digest(), int64(asset.GetSize()))
}

// Candidates lists a limited number of recent releases. Publishers can submit older versions directly.
func (g *GitHub) Candidates(ctx context.Context, s Source) ([]Submission, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	owner, name, _ := strings.Cut(s.Repository, "/")
	releases, _, err := g.api.Repositories.ListReleases(ctx, owner, name, &github.ListOptions{PerPage: 20})
	if err != nil {
		return nil, err
	}
	var result []Submission
	for _, release := range releases {
		if release.GetDraft() || release.GetPrerelease() || !release.GetImmutable() {
			continue
		}
		for _, asset := range release.Assets {
			if asset.GetName() == s.Asset {
				candidate := Submission{SchemaVersion: 1, Provider: "github", Repository: strings.ToLower(s.Repository), Tag: release.GetTagName(), Asset: s.Asset, SHA256: strings.TrimPrefix(asset.GetDigest(), "sha256:"), Kind: s.Kind}
				if s.Kind == "manifest" {
					distribution, err := ReleaseAsset(candidate.Asset, candidate.SHA256)
					if err != nil {
						return nil, err
					}
					candidate.SchemaVersion, candidate.Artifact = 2, distribution
					candidate.Asset, candidate.SHA256 = "", ""
				}
				if err := candidate.Validate(); err != nil {
					return nil, err
				}
				result = append(result, candidate)
			}
		}
	}
	return result, nil
}

// ResolveRelease resolves a GitHub release using its repository and tag, rather than a publisher-supplied URL.
func (g *GitHub) ResolveRelease(ctx context.Context, s Submission) (Release, error) {
	release, _, err := g.resolvePublicationRelease(ctx, s)
	return release, err
}

func (g *GitHub) DownloadRelease(ctx context.Context, s Submission, r Release, path string) error {
	if r.Entry.URL != assetURL(s) || (r.DownloadURL != assetURL(s) && !strings.EqualFold(r.DownloadURL, assetURL(s))) {
		return errors.New("invalid GitHub artifact URL")
	}
	size, err := strconv.Atoi(strconv.FormatInt(r.Size, 10))
	if err != nil {
		return err
	}
	return g.Download(ctx, s, &github.ReleaseAsset{Size: new(size), BrowserDownloadURL: new(r.DownloadURL)}, path)
}
