//go:build azure

package grant

import (
	"context"
	"fmt"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/mrchypark/rhiza"
)

func restoreNamespaceEmptyAzure(ctx context.Context, c rhiza.Config, occupied func(string) bool, failure func() error) error {
	client, err := restoreAzureClient(c)
	if err != nil {
		return failure()
	}
	pager := client.NewListBlobsFlatPager(c.ObjStoreBucket, &azblob.ListBlobsFlatOptions{Prefix: &c.ObjStorePrefix})
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return failure()
		}
		if page.Segment == nil {
			continue
		}
		for _, item := range page.Segment.BlobItems {
			if item != nil && item.Name != nil && occupied(*item.Name) {
				return fmt.Errorf("restore object namespace is occupied")
			}
		}
	}
	return nil
}

func restoreAzureClient(c rhiza.Config) (*azblob.Client, error) {
	if c.ObjStoreAzureConnectionString != "" {
		if c.ObjStoreEndpoint != "" || c.ObjStoreAzureStorageAccountKey != "" || c.ObjStoreAzureTenantID != "" || c.ObjStoreAzureClientID != "" || c.ObjStoreAzureClientSecret != "" || c.ObjStoreAzureUserAssignedID != "" {
			return nil, fmt.Errorf("ambiguous Azure endpoint")
		}
		fields := map[string]string{}
		for _, entry := range strings.Split(c.ObjStoreAzureConnectionString, ";") {
			if entry == "" {
				continue
			}
			key, value, ok := strings.Cut(entry, "=")
			key = strings.ToLower(key)
			if _, duplicate := fields[key]; !ok || duplicate {
				return nil, fmt.Errorf("ambiguous Azure connection string")
			}
			fields[key] = value
		}
		if c.ObjStoreAzureStorageAccount != "" && fields["accountname"] != c.ObjStoreAzureStorageAccount {
			return nil, fmt.Errorf("Azure connection string account does not match configured account")
		}
		return azblob.NewClientFromConnectionString(c.ObjStoreAzureConnectionString, nil)
	}
	if c.ObjStoreAzureStorageAccount == "" || c.ObjStoreEndpoint != "" || c.ObjStoreInsecure {
		return nil, fmt.Errorf("explicit Azure storage account without endpoint override required")
	}
	endpoint := "https://" + c.ObjStoreAzureStorageAccount + ".blob.core.windows.net/"
	if c.ObjStoreAzureStorageAccountKey != "" {
		if c.ObjStoreAzureTenantID != "" || c.ObjStoreAzureClientID != "" || c.ObjStoreAzureClientSecret != "" || c.ObjStoreAzureUserAssignedID != "" {
			return nil, fmt.Errorf("ambiguous Azure credential")
		}
		key, err := azblob.NewSharedKeyCredential(c.ObjStoreAzureStorageAccount, c.ObjStoreAzureStorageAccountKey)
		if err != nil {
			return nil, err
		}
		return azblob.NewClientWithSharedKeyCredential(endpoint, key, nil)
	}
	var credential azcore.TokenCredential
	var err error
	if c.ObjStoreAzureTenantID != "" && c.ObjStoreAzureClientID != "" && c.ObjStoreAzureClientSecret != "" && c.ObjStoreAzureUserAssignedID == "" {
		credential, err = azidentity.NewClientSecretCredential(c.ObjStoreAzureTenantID, c.ObjStoreAzureClientID, c.ObjStoreAzureClientSecret, nil)
	} else if c.ObjStoreAzureUserAssignedID != "" && c.ObjStoreAzureTenantID == "" && c.ObjStoreAzureClientID == "" && c.ObjStoreAzureClientSecret == "" {
		credential, err = azidentity.NewManagedIdentityCredential(&azidentity.ManagedIdentityCredentialOptions{ID: azidentity.ClientID(c.ObjStoreAzureUserAssignedID)})
	} else {
		return nil, fmt.Errorf("explicit Azure credential required")
	}
	if err != nil {
		return nil, err
	}
	return azblob.NewClient(endpoint, credential, nil)
}
