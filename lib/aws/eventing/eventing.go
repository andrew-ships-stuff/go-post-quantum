// Package eventing demonstrates SNS to SQS fanout with the AWS SDK v2.
// Supply a config from awsx.Config to keep requests on a local emulator.
package eventing

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

// Fanout creates a queue and topic, authorizes SNS to send to the queue,
// publishes one message, receives it, and deletes the received message.
func Fanout(ctx context.Context, cfg aws.Config, name, message string) (string, error) {
	queue := sqs.NewFromConfig(cfg)
	topic := sns.NewFromConfig(cfg)
	createdQueue, err := queue.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: aws.String(name + "-queue")})
	if err != nil {
		return "", fmt.Errorf("create queue: %w", err)
	}
	queueURL := aws.ToString(createdQueue.QueueUrl)
	if queueURL == "" {
		return "", fmt.Errorf("create queue returned no URL")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = queue.DeleteQueue(cleanup, &sqs.DeleteQueueInput{QueueUrl: aws.String(queueURL)})
	}()
	attrs, err := queue.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{
		QueueUrl: aws.String(queueURL), AttributeNames: []types.QueueAttributeName{types.QueueAttributeNameQueueArn},
	})
	if err != nil {
		return "", fmt.Errorf("get queue ARN: %w", err)
	}
	if attrs.Attributes["QueueArn"] == "" {
		return "", fmt.Errorf("get queue attributes returned no ARN")
	}
	queueARN := attrs.Attributes["QueueArn"]
	createdTopic, err := topic.CreateTopic(ctx, &sns.CreateTopicInput{Name: aws.String(name + "-topic")})
	if err != nil {
		return "", fmt.Errorf("create topic: %w", err)
	}
	topicARN := aws.ToString(createdTopic.TopicArn)
	if topicARN == "" {
		return "", fmt.Errorf("create topic returned no ARN")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, _ = topic.DeleteTopic(cleanup, &sns.DeleteTopicInput{TopicArn: aws.String(topicARN)})
	}()
	policy, err := json.Marshal(map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{map[string]any{
			"Effect": "Allow", "Principal": map[string]string{"Service": "sns.amazonaws.com"},
			"Action": "sqs:SendMessage", "Resource": queueARN,
			"Condition": map[string]any{"ArnEquals": map[string]string{"aws:SourceArn": topicARN}},
		}},
	})
	if err != nil {
		return "", err
	}
	if _, err := queue.SetQueueAttributes(ctx, &sqs.SetQueueAttributesInput{
		QueueUrl: aws.String(queueURL), Attributes: map[string]string{"Policy": string(policy)},
	}); err != nil {
		return "", fmt.Errorf("set queue policy: %w", err)
	}
	if _, err := topic.Subscribe(ctx, &sns.SubscribeInput{
		TopicArn: aws.String(topicARN), Protocol: aws.String("sqs"), Endpoint: aws.String(queueARN),
		Attributes: map[string]string{"RawMessageDelivery": "true"},
	}); err != nil {
		return "", fmt.Errorf("subscribe queue: %w", err)
	}
	if _, err := topic.Publish(ctx, &sns.PublishInput{TopicArn: aws.String(topicARN), Message: aws.String(message)}); err != nil {
		return "", fmt.Errorf("publish: %w", err)
	}
	for attempt := 0; attempt < 5; attempt++ {
		got, err := queue.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{
			QueueUrl: aws.String(queueURL), MaxNumberOfMessages: 1, WaitTimeSeconds: 2,
		})
		if err != nil {
			return "", fmt.Errorf("receive: %w", err)
		}
		if len(got.Messages) == 0 {
			continue
		}
		m := got.Messages[0]
		body := aws.ToString(m.Body)
		if _, err := queue.DeleteMessage(ctx, &sqs.DeleteMessageInput{QueueUrl: aws.String(queueURL), ReceiptHandle: m.ReceiptHandle}); err != nil {
			return "", fmt.Errorf("delete message: %w", err)
		}
		if body != message {
			return "", fmt.Errorf("unexpected queue message %q", body)
		}
		return body, nil
	}
	return "", fmt.Errorf("published message did not arrive in queue")
}
