// Copyright (c) KAITO authors.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build e2e

// Package e2e contains end-to-end tests that run against a real kind cluster.
//
// This file tests the full API key lifecycle:
//   - Create APIKey CR → operator creates Secret with the raw key
//   - IndexSyncer joins APIKey status with the declared Secret in memory
//   - gRPC ext_authz Check: allow with correct key+host, deny otherwise
//
// Prerequisites:
//
//	make setup-test-env                          # kind + Istio (or kind-create for no Istio)
//	make kind-load-operator kind-load-authz      # build + load images
//	helm install llm-gateway-apikey chart/llm-gateway-apikey \
//	  --namespace llm-gateway --create-namespace \
//	  --set operator.image.repository=localhost/apikey-operator \
//	  --set operator.image.tag=latest \
//	  --set authz.image.repository=localhost/apikey-authz \
//	  --set authz.image.tag=latest \
//	  --set global.imagePullPolicy=Never \
//	  --set istio.enabled=false
//
// Run with:
//
//	make e2e-test
package e2e

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/kaito-project/llm-gateway-auth/api/v1alpha1"
)

func TestAPIKeyLifecycle(t *testing.T) {
	testNS := createNamespace(t, "e2e-apikey")
	_ = createAPIKey(t, testNS, "720h")

	// Authorization requires coherent Active status and the declared Secret.
	waitForAPIKeyPhase(t, testNS, apiKeyName, v1alpha1.PhaseActive, defaultTimeout)
	sec := waitForSecret(t, testNS, apiKeySecret, defaultTimeout)
	rawKey := string(sec.Data["apiKey"])
	assert.NotEmpty(t, rawKey, "Secret should contain an apiKey")
	assert.True(t, strings.HasPrefix(rawKey, defaultPrefix), "key should have the configured prefix")
	t.Logf("API key created: %s... (len=%d)", rawKey[:6], len(rawKey))

	// Port-forward to the authz gRPC service.
	authzClient := setupAuthzClient(t)
	time.Sleep(indexSyncWait)
	host := namespaceHost(testNS)

	// Valid key + correct namespace host → ALLOW.
	t.Run("allow_valid_key_correct_host", func(t *testing.T) {
		resp := assertAllowed(t, authzClient, makeCheckRequest(host, "Bearer "+rawKey, "/v1/chat/completions"))

		// Verify tenant headers are injected.
		okResp := resp.GetOkResponse()
		assert.NotNil(t, okResp, "expected OkResponse")
		headerMap := map[string]string{}
		for _, h := range okResp.GetHeaders() {
			headerMap[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
		}
		assert.Equal(t, testNS, headerMap["x-tenant-namespace"])
		assert.NotEmpty(t, headerMap["x-key-id"])
		t.Logf("x-tenant-namespace=%s x-key-id=%s", headerMap["x-tenant-namespace"], headerMap["x-key-id"])
	})

	// Valid key + wrong namespace host → DENY.
	t.Run("deny_valid_key_wrong_host", func(t *testing.T) {
		assertDenied(t, authzClient, makeCheckRequest("wrong-namespace."+gwDomain, "Bearer "+rawKey, "/v1/chat/completions"))
	})

	// Missing Authorization header → DENY.
	t.Run("deny_missing_auth_header", func(t *testing.T) {
		assertDenied(t, authzClient, makeCheckRequest(host, "", "/v1/chat/completions"))
	})

	// Invalid key → DENY.
	t.Run("deny_invalid_key", func(t *testing.T) {
		assertDenied(t, authzClient, makeCheckRequest(host, "Bearer sk-totally-bogus-key", "/v1/chat/completions"))
	})

	// No host subdomain → DENY (cannot resolve namespace).
	t.Run("deny_no_host_subdomain", func(t *testing.T) {
		assertDenied(t, authzClient, makeCheckRequest("localhost", "Bearer "+rawKey, "/v1/chat/completions"))
	})
}

func TestAPIKeyRotation(t *testing.T) {
	authzClient := setupAuthzClient(t)
	testNS := createNamespace(t, "e2e-rotate")
	apiKey := createAPIKey(t, testNS, "720h")

	// Wait for the initial key to become Active.
	initialKey := waitForAPIKeyPhase(t, testNS, apiKeyName, v1alpha1.PhaseActive, defaultTimeout)
	require.NotNil(t, initialKey.Status.Primary)
	initialSecret := waitForSecret(t, testNS, apiKeySecret, defaultTimeout)
	previousPrimary := string(initialSecret.Data["apiKey"])
	require.NotEmpty(t, previousPrimary)

	// Trigger rotation by setting rotateAt to the past with a short grace period.
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(apiKey), apiKey); err != nil {
			return err
		}
		past := metav1.NewTime(time.Now().Add(-1 * time.Second))
		apiKey.Spec.Rotation = &v1alpha1.RotationSpec{
			RotateAt:    &past,
			GracePeriod: "1m",
		}
		return k8sClient.Update(ctx, apiKey)
	})
	require.NoError(t, err)

	// Wait for rotation to complete (status.Secondary is set).
	rotatedKey := waitForAPIKeyRotation(t, testNS, apiKeyName, defaultTimeout)
	require.NotNil(t, rotatedKey.Status.Primary)
	require.NotNil(t, rotatedKey.Status.Secondary)
	assert.NotEqual(t, initialKey.Status.Primary.KeyID, rotatedKey.Status.Primary.KeyID,
		"rotation must replace the primary key")
	assert.Equal(t, initialKey.Status.Primary.KeyID, rotatedKey.Status.Secondary.KeyID,
		"rotation must promote the previous primary to secondary")
	assert.NotEqual(t, rotatedKey.Status.Primary.KeyID, rotatedKey.Status.Secondary.KeyID,
		"primary and secondary keyIDs should differ after rotation")
	t.Logf("Rotation complete: newKeyID=%s secondaryKeyID=%s",
		rotatedKey.Status.Primary.KeyID, rotatedKey.Status.Secondary.KeyID)
	rotationEvent := waitForAPIKeyEvent(t, rotatedKey, corev1.EventTypeNormal, "Rotated", "apikey-operator", defaultTimeout)
	assert.Equal(t, "Rotated", rotationEvent.Action)

	// Fetch the rotated Secret — it should have both keys.
	var rotatedSec corev1.Secret
	require.NoError(t, k8sClient.Get(ctx, client.ObjectKey{Namespace: testNS, Name: apiKeySecret}, &rotatedSec))
	newKey := string(rotatedSec.Data["apiKey"])
	secondaryKey := string(rotatedSec.Data["secondaryApiKey"])
	require.NotEmpty(t, newKey)
	require.True(t, newKey != previousPrimary, "rotation must change the primary key")
	require.True(t, secondaryKey == previousPrimary, "secondary must retain the pre-rotation primary")

	// Observe key stability while the authz index catches up, including the operator's 1s requeue.
	for deadline := time.Now().Add(indexSyncWait); time.Now().Before(deadline); {
		var observed corev1.Secret
		require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(&rotatedSec), &observed))
		require.True(t, string(observed.Data["apiKey"]) == newKey,
			"primary changed again without another rotation request")
		require.True(t, string(observed.Data["secondaryApiKey"]) == previousPrimary,
			"the pre-rotation primary was lost during the grace period")
		time.Sleep(pollInterval)
	}
	host := namespaceHost(testNS)

	t.Run("allow_new_key", func(t *testing.T) {
		assertAllowed(t, authzClient, makeCheckRequest(host, "Bearer "+newKey, "/v1/chat/completions"))
	})

	t.Run("allow_previous_key_during_grace_period", func(t *testing.T) {
		assertAllowed(t, authzClient, makeCheckRequest(host, "Bearer "+previousPrimary, "/v1/chat/completions"))
	})

	t.Run("deny_bogus_key_after_rotation", func(t *testing.T) {
		assertDenied(t, authzClient, makeCheckRequest(host, "Bearer sk-totally-bogus", "/v1/chat/completions"))
	})
}

func TestAPIKeyExpiry(t *testing.T) {
	testNS := createNamespace(t, "e2e-expiry")
	// Establish the port-forward before starting the finite lifetime. Leave more
	// than the 30s reconciliation timeout plus the 5s index wait so a slow setup
	// cannot reach expiry before the pre-expiry assertion.
	authzClient := setupAuthzClient(t)
	_ = createAPIKey(t, testNS, "45s")

	activeKey := waitForAPIKeyPhase(t, testNS, apiKeyName, v1alpha1.PhaseActive, defaultTimeout)
	require.NotNil(t, activeKey.Status.Primary)
	require.NotNil(t, activeKey.Status.Primary.ExpiresAt)
	expiresAt := activeKey.Status.Primary.ExpiresAt.Time

	sec := waitForSecret(t, testNS, apiKeySecret, defaultTimeout)
	rawKey := string(sec.Data["apiKey"])
	require.NotEmpty(t, rawKey)
	t.Logf("Key created: %s... (len=%d, expiresAt=%s)", rawKey[:6], len(rawKey), expiresAt.Format(time.RFC3339Nano))

	time.Sleep(indexSyncWait)
	host := namespaceHost(testNS)
	assertAllowed(t, authzClient, makeCheckRequest(host, "Bearer "+rawKey, "/v1/chat/completions"))

	// Cross the persisted deadline and verify request-time enforcement even if
	// the authz index still contains the record.
	if wait := time.Until(expiresAt.Add(pollInterval)); wait > 0 {
		time.Sleep(wait)
	}
	assertDenied(t, authzClient, makeCheckRequest(host, "Bearer "+rawKey, "/v1/chat/completions"))

	expiredKey := waitForAPIKeyPhase(t, testNS, apiKeyName, v1alpha1.PhaseExpired, defaultTimeout)
	require.NotNil(t, expiredKey.Status.Primary)
	require.NotNil(t, expiredKey.Status.Primary.ExpiresAt)
	assert.True(t, expiredKey.Status.Primary.ExpiresAt.Time.Equal(expiresAt))
	assert.Nil(t, expiredKey.Status.Secondary)
	assert.Nil(t, expiredKey.Status.SecretRef)

	var deletedSecret corev1.Secret
	err := k8sClient.Get(ctx, client.ObjectKey{Namespace: testNS, Name: apiKeySecret}, &deletedSecret)
	assert.True(t, apierrors.IsNotFound(err), "owned key Secret must be deleted before Expired status is persisted")

	readyCond := findCondition(expiredKey.Status.Conditions, "Ready")
	require.NotNil(t, readyCond, "expected Ready condition")
	assert.Equal(t, metav1.ConditionFalse, readyCond.Status)
	assert.Equal(t, "Expired", readyCond.Reason)
	expiryEvent := waitForAPIKeyEvent(t, expiredKey, corev1.EventTypeWarning, "Expired", "apikey-operator", defaultTimeout)
	assert.Equal(t, "Expired", expiryEvent.Action)

	// Deletion/relist must not create a stale allow window.
	assertDenied(t, authzClient, makeCheckRequest(host, "Bearer "+rawKey, "/v1/chat/completions"))
	time.Sleep(indexSyncWait)
	assertDenied(t, authzClient, makeCheckRequest(host, "Bearer "+rawKey, "/v1/chat/completions"))
}
