// Package dynamodb provides a small SDK v2 key/value example. PQC posture:
// transport depends on TLS endpoint support; Floci uses plain HTTP.
package dynamodb

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	sdk "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// Store is a small DynamoDB client for string ID/value records.
type Store struct{ client *sdk.Client }

// New builds a Store from an explicitly supplied SDK configuration.
func New(cfg aws.Config) *Store { return &Store{client: sdk.NewFromConfig(cfg)} }

// CreateTable creates a pay-per-request table keyed by string "id".
func (s *Store) CreateTable(ctx context.Context, name string) error {
	_, err := s.client.CreateTable(ctx, &sdk.CreateTableInput{TableName: aws.String(name), AttributeDefinitions: []types.AttributeDefinition{{AttributeName: aws.String("id"), AttributeType: types.ScalarAttributeTypeS}}, KeySchema: []types.KeySchemaElement{{AttributeName: aws.String("id"), KeyType: types.KeyTypeHash}}, BillingMode: types.BillingModePayPerRequest})
	return err
}

// Put stores a string value under id.
func (s *Store) Put(ctx context.Context, table, id, value string) error {
	_, err := s.client.PutItem(ctx, &sdk.PutItemInput{TableName: aws.String(table), Item: map[string]types.AttributeValue{"id": &types.AttributeValueMemberS{Value: id}, "value": &types.AttributeValueMemberS{Value: value}}})
	return err
}

// Get returns a string value or an error if the item is absent.
func (s *Store) Get(ctx context.Context, table, id string) (string, error) {
	out, err := s.client.GetItem(ctx, &sdk.GetItemInput{TableName: aws.String(table), Key: map[string]types.AttributeValue{"id": &types.AttributeValueMemberS{Value: id}}})
	if err != nil {
		return "", err
	}
	if v, ok := out.Item["value"].(*types.AttributeValueMemberS); ok {
		return v.Value, nil
	}
	return "", fmt.Errorf("dynamodb: item %q not found in table %q", id, table)
}
