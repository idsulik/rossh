package cloud

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/secrets"
)

// awsBaseRegion is where the list of enabled regions is asked for when the
// account does not name its regions.
const awsBaseRegion = "us-east-1"

// awsRegionWorkers bounds how many regions are listed at once.
const awsRegionWorkers = 6

// awsEC2 is the EC2 API of one AWS account, in the regions it scans.
//
// IMPORTANT: rossh never reads local AWS credentials or configuration.
// The SDK's config.LoadDefaultConfig is deliberately not used, because it
// reads AWS_* environment variables, ~/.aws/config and ~/.aws/credentials
// (and may call the instance metadata service). Instead every client is
// built from an explicit aws.Config holding only the access key the user
// entered in rossh (a static credentials provider), an explicit region, a
// fixed endpoint and a hardened HTTP client, with no shared config sources.
type awsEC2 struct {
	accessKeyID string
	secret      string
	// regions are the regions to scan; empty means every enabled region.
	regions []string
	http    *http.Client

	mu      sync.Mutex
	clients map[string]*ec2.Client
	// enabled caches the enabled regions once listed.
	enabled []string
}

func newAWS(accessKeyID, secret string, regions []string, hc *http.Client) *awsEC2 {
	return &awsEC2{
		accessKeyID: accessKeyID,
		secret:      secret,
		regions:     slices.Clone(regions),
		http:        hardened(hc),
		clients:     map[string]*ec2.Client{},
	}
}

// awsEndpoint is the EC2 API address of region.
func awsEndpoint(region string) string {
	suffix := "amazonaws.com"
	if strings.HasPrefix(region, "cn-") {
		suffix = "amazonaws.com.cn"
	}
	return "ec2." + region + "." + suffix
}

// client returns the EC2 client of region.
func (a *awsEC2) client(region string) (*ec2.Client, error) {
	// The region becomes part of the API host name; accept only real
	// region names.
	if !accounts.ValidRegion(region) {
		return nil, fmt.Errorf("%q is not an AWS region name", region)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok := a.clients[region]; ok {
		return c, nil
	}
	host := awsEndpoint(region)
	// An explicit configuration: only the credentials entered in rossh,
	// no environment variables, no shared config or credentials files.
	cfg := aws.Config{
		Region:      region,
		Credentials: aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider(a.accessKeyID, a.secret, "")),
		HTTPClient:  &pinnedHTTP{c: a.http, host: host},
		// No ConfigSources: nothing is loaded from ~/.aws.
		ConfigSources: nil,
	}
	c := ec2.NewFromConfig(cfg, func(o *ec2.Options) {
		// Pin the endpoint, so no environment variable or shared
		// setting can redirect requests elsewhere.
		o.BaseEndpoint = aws.String("https://" + host)
		o.Region = region
	})
	a.clients[region] = c
	return c, nil
}

// pinnedHTTP sends the SDK's requests only to one https host and caps the
// size of each response.
type pinnedHTTP struct {
	c    *http.Client
	host string
}

func (p *pinnedHTTP) Do(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, p.host) || req.URL.User != nil {
		return nil, fmt.Errorf("refusing to send the AWS access key to %s://%s, which is not the EC2 API address %s", req.URL.Scheme, req.URL.Host, p.host)
	}
	resp, err := p.c.Do(req)
	if err != nil {
		return nil, err
	}
	resp.Body = &cappedBody{rc: resp.Body, left: maxBody}
	return resp, nil
}

// cappedBody fails a read once more than left bytes were read.
type cappedBody struct {
	rc   io.ReadCloser
	left int64
}

func (b *cappedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, fmt.Errorf("the AWS response is larger than %d MiB", maxBody>>20)
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	return n, err
}

func (b *cappedBody) Close() error { return b.rc.Close() }

// wrap turns an SDK error into a short message without credentials.
func (a *awsEC2) wrap(region string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, errRedirect) {
		return fmt.Errorf("AWS %s: %w", region, errRedirect)
	}
	var ae smithy.APIError
	if errors.As(err, &ae) {
		op := ""
		var oe *smithy.OperationError
		if errors.As(err, &oe) {
			op = " ec2:" + oe.Operation()
		}
		var hint string
		switch ae.ErrorCode() {
		case "AuthFailure", "InvalidClientTokenId", "SignatureDoesNotMatch", "UnrecognizedClientException":
			hint = "the access key was rejected; it may be wrong, inactive or deleted"
		case "UnauthorizedOperation", "AccessDenied", "AccessDeniedException":
			hint = "the access key lacks the permission" + op
		case "OptInRequired":
			hint = "the region is not enabled for this account"
		case "RequestLimitExceeded", "Throttling", "ThrottlingException":
			hint = "AWS rate limit reached; try again later"
		}
		msg := ae.ErrorMessage()
		// An authorization failure carries a long encoded blob; drop it.
		if i := strings.Index(msg, "Encoded authorization failure message"); i >= 0 {
			msg = strings.TrimSpace(strings.TrimRight(msg[:i], " ."))
		}
		out := fmt.Sprintf("AWS %s answered %s", region, ae.ErrorCode())
		if msg != "" {
			out += ": " + clip(msg)
		}
		if hint != "" {
			out += " (" + hint + ")"
		}
		if ae.ErrorCode() == "InvalidKeyPair.NotFound" {
			return &notFoundError{secrets.Redact(out, a.accessKeyID, a.secret)}
		}
		return errors.New(secrets.Redact(out, a.accessKeyID, a.secret))
	}
	return errors.New(secrets.Redact(fmt.Sprintf("AWS %s request failed: %v", region, err), a.accessKeyID, a.secret))
}

// scanRegions returns the regions to scan: the account's, or every region
// enabled for it.
func (a *awsEC2) scanRegions(ctx context.Context) ([]string, error) {
	if len(a.regions) > 0 {
		return a.regions, nil
	}
	a.mu.Lock()
	cached := a.enabled
	a.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	c, err := a.client(awsBaseRegion)
	if err != nil {
		return nil, err
	}
	out, err := c.DescribeRegions(ctx, &ec2.DescribeRegionsInput{AllRegions: aws.Bool(false)})
	if err != nil {
		return nil, a.wrap(awsBaseRegion, err)
	}
	var regions []string
	for _, r := range out.Regions {
		name := aws.ToString(r.RegionName)
		if accounts.ValidRegion(name) {
			regions = append(regions, name)
		}
	}
	slices.Sort(regions)
	a.mu.Lock()
	a.enabled = regions
	a.mu.Unlock()
	return regions, nil
}

// eachRegion runs f in every scanned region, a few at a time, and
// collects the errors by region.
func (a *awsEC2) eachRegion(ctx context.Context, f func(ctx context.Context, region string, c *ec2.Client) error) error {
	regions, err := a.scanRegions(ctx)
	if err != nil {
		return err
	}
	failed := map[string]string{}
	var mu sync.Mutex
	sem := make(chan struct{}, awsRegionWorkers)
	var wg sync.WaitGroup
	for _, r := range regions {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			c, err := a.client(r)
			if err == nil {
				err = f(ctx, r, c)
			}
			if err != nil {
				mu.Lock()
				failed[r] = strings.TrimPrefix(a.wrap(r, err).Error(), "AWS "+r+" ")
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(failed) == len(regions) && len(regions) > 0 {
		// Nothing could be listed; one representative error is clearer.
		r := regions[0]
		return fmt.Errorf("AWS %s %s", r, failed[r])
	}
	if len(failed) > 0 {
		return &RegionError{Failed: failed}
	}
	return nil
}

func (a *awsEC2) Check(ctx context.Context) (string, error) {
	if len(a.regions) > 0 {
		c, err := a.client(a.regions[0])
		if err != nil {
			return "", err
		}
		if _, err := c.DescribeKeyPairs(ctx, &ec2.DescribeKeyPairsInput{}); err != nil {
			return "", a.wrap(a.regions[0], err)
		}
		return fmt.Sprintf("%d region%s to scan", len(a.regions), plural(len(a.regions))), nil
	}
	regions, err := a.scanRegions(ctx)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d enabled region%s to scan", len(regions), plural(len(regions))), nil
}

func (a *awsEC2) ListVMs(ctx context.Context) ([]VM, error) {
	var mu sync.Mutex
	var vms []VM
	err := a.eachRegion(ctx, func(ctx context.Context, region string, c *ec2.Client) error {
		var found []VM
		pages := ec2.NewDescribeInstancesPaginator(c, &ec2.DescribeInstancesInput{
			Filters:    []ec2types.Filter{{Name: aws.String("instance-state-name"), Values: []string{"running"}}},
			MaxResults: aws.Int32(1000),
		})
		for n := 0; pages.HasMorePages() && n < maxPages; n++ {
			out, err := pages.NextPage(ctx)
			if err != nil {
				return err
			}
			for _, res := range out.Reservations {
				for _, in := range res.Instances {
					if in.State != nil && in.State.Name != ec2types.InstanceStateNameRunning {
						continue
					}
					vm := VM{ID: aws.ToString(in.InstanceId), Region: region, IPv4: aws.ToString(in.PublicIpAddress), IPv6: aws.ToString(in.Ipv6Address)}
					if vm.IPv6 == "" {
						for _, ni := range in.NetworkInterfaces {
							if len(ni.Ipv6Addresses) > 0 {
								vm.IPv6 = aws.ToString(ni.Ipv6Addresses[0].Ipv6Address)
								break
							}
						}
					}
					for _, t := range in.Tags {
						if aws.ToString(t.Key) == "Name" {
							vm.Name = aws.ToString(t.Value)
						}
					}
					if vm.Name == "" {
						vm.Name = vm.ID
					}
					if vm.Address() != "" {
						found = append(found, vm)
					}
				}
			}
		}
		mu.Lock()
		vms = append(vms, found...)
		mu.Unlock()
		return nil
	})
	sortVMs(vms)
	return vms, err
}

func (a *awsEC2) ListKeys(ctx context.Context) ([]Key, error) {
	var mu sync.Mutex
	var keys []Key
	err := a.eachRegion(ctx, func(ctx context.Context, region string, c *ec2.Client) error {
		out, err := c.DescribeKeyPairs(ctx, &ec2.DescribeKeyPairsInput{IncludePublicKey: aws.Bool(true)})
		if err != nil {
			return err
		}
		found := make([]Key, 0, len(out.KeyPairs))
		for _, kp := range out.KeyPairs {
			found = append(found, awsKey(region, kp))
		}
		mu.Lock()
		keys = append(keys, found...)
		mu.Unlock()
		return nil
	})
	slices.SortFunc(keys, func(x, y Key) int {
		if c := strings.Compare(x.Region, y.Region); c != 0 {
			return c
		}
		return strings.Compare(x.Name, y.Name)
	})
	return keys, err
}

func awsKey(region string, kp ec2types.KeyPairInfo) Key {
	line, fp := parsePublicKey(aws.ToString(kp.PublicKey))
	k := Key{ID: aws.ToString(kp.KeyPairId), Name: aws.ToString(kp.KeyName), Region: region, PublicKey: line, Fingerprint: fp}
	if kp.CreateTime != nil {
		k.CreatedAt = *kp.CreateTime
	}
	return k
}

func (a *awsEC2) ImportKey(ctx context.Context, region, name, publicKey string) (Key, error) {
	c, err := a.client(region)
	if err != nil {
		return Key{}, err
	}
	out, err := c.ImportKeyPair(ctx, &ec2.ImportKeyPairInput{KeyName: aws.String(name), PublicKeyMaterial: []byte(publicKey)})
	if err != nil {
		return Key{}, a.wrap(region, err)
	}
	line, fp := parsePublicKey(publicKey)
	return Key{ID: aws.ToString(out.KeyPairId), Name: aws.ToString(out.KeyName), Region: region, PublicKey: line, Fingerprint: fp}, nil
}

func (a *awsEC2) DeleteKey(ctx context.Context, k Key) error {
	c, err := a.client(k.Region)
	if err != nil {
		return err
	}
	in := &ec2.DeleteKeyPairInput{}
	if k.ID != "" {
		in.KeyPairId = aws.String(k.ID)
	} else {
		in.KeyName = aws.String(k.Name)
	}
	_, err = c.DeleteKeyPair(ctx, in)
	return a.wrap(k.Region, err)
}

func sortVMs(vms []VM) {
	slices.SortFunc(vms, func(x, y VM) int {
		if c := strings.Compare(x.Region, y.Region); c != 0 {
			return c
		}
		return strings.Compare(x.Name, y.Name)
	})
}
