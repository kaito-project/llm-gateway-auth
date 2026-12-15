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

package controller

import (
	"context"
	"encoding/json"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/kaito-project/llm-gateway-auth/api/v1alpha1"
	"github.com/kaito-project/llm-gateway-auth/internal/keyutil"
)

const rotationStateAnnotation = "kaito.sh/rotation-state"

// rotationState is committed atomically with the key pair, independently of APIKey status.
type rotationState struct {
	Primary   *v1alpha1.KeyStatus `json:"primary"`
	Secondary *v1alpha1.KeyStatus `json:"secondary"`
	RotateAt  *metav1.Time        `json:"rotateAt,omitempty"`
	RotatedAt *metav1.Time        `json:"rotatedAt,omitempty"`
}

func (r *APIKeyReconciler) secretReader() client.Reader {
	if r.APIReader != nil {
		return r.APIReader
	}
	return r.Client
}

func (state *rotationState) writeToSecret(secret *corev1.Secret) error {
	encoded, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if secret.Annotations == nil {
		secret.Annotations = make(map[string]string)
	}
	secret.Annotations[rotationStateAnnotation] = string(encoded)
	return nil
}

func readRotationState(secret *corev1.Secret, now time.Time) *rotationState {
	var state rotationState
	if err := json.Unmarshal([]byte(secret.Annotations[rotationStateAnnotation]), &state); err != nil {
		return nil
	}
	if state.Primary == nil || state.Secondary == nil || state.Secondary.ExpiresAt == nil ||
		state.Secondary.ExpiresAt.IsZero() ||
		(state.Primary.ExpiresAt != nil && state.Primary.ExpiresAt.IsZero()) {
		return nil
	}
	primary := secret.Data[keyutil.SecretKey]
	if len(primary) == 0 || keyutil.KeyIDFromHash(keyutil.HashKey(string(primary))) != state.Primary.KeyID {
		return nil
	}
	secondary := secret.Data[keyutil.SecondarySecretKey]
	if len(secondary) == 0 && !now.Before(state.Secondary.ExpiresAt.Time) {
		state.Secondary = nil
	} else if len(secondary) == 0 || keyutil.KeyIDFromHash(keyutil.HashKey(string(secondary))) != state.Secondary.KeyID {
		return nil
	}
	return &state
}

func (r *APIKeyReconciler) recoverRotationStatus(ctx context.Context, apiKey *v1alpha1.APIKey, secret *corev1.Secret, state *rotationState, now time.Time) error {
	if equality.Semantic.DeepEqual(apiKey.Status.Primary, state.Primary) &&
		equality.Semantic.DeepEqual(apiKey.Status.Secondary, state.Secondary) &&
		apiKey.Status.SecretRef != nil && apiKey.Status.SecretRef.Name == secret.Name &&
		(state.RotatedAt == nil || apiKey.Status.LastRotatedAt.Equal(state.RotatedAt)) {
		return nil
	}
	if err := r.persistRotationStatus(ctx, apiKey, secret, state, now); err != nil {
		return err
	}
	if state.RotatedAt != nil {
		r.emitEvent(apiKey, corev1.EventTypeNormal, eventReasonRotated, "Recovered committed key rotation from Secret")
	} else {
		r.emitEvent(apiKey, corev1.EventTypeNormal, "Synced", "Recovered committed key state from Secret")
	}
	return nil
}

func (r *APIKeyReconciler) persistRotationStatus(ctx context.Context, apiKey *v1alpha1.APIKey, secret *corev1.Secret, state *rotationState, now time.Time) error {
	return r.updateStatusFromSnapshot(ctx, apiKey, func(obj *v1alpha1.APIKey) {
		obj.Status.SecretRef = &v1alpha1.SecretReference{Name: secret.Name}
		obj.Status.Primary = state.Primary.DeepCopy()
		obj.Status.Secondary = state.Secondary.DeepCopy()
		reason, message := "Synced", "Key is active"
		if state.RotatedAt != nil {
			obj.Status.LastRotatedAt = state.RotatedAt.DeepCopy()
			reason, message = eventReasonRotated, "Key rotation committed in Secret"
		}
		obj.Status.LastSyncedAt = &metav1.Time{Time: now}
		obj.Status.Phase = v1alpha1.PhaseActive
		meta.SetStatusCondition(&obj.Status.Conditions, metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionTrue,
			Reason:             reason,
			Message:            message,
			LastTransitionTime: metav1.NewTime(now),
		})
	})
}

// statusIsCurrent prevents regenerating key material based on a lagging APIKey cache.
func (r *APIKeyReconciler) statusIsCurrent(ctx context.Context, apiKey *v1alpha1.APIKey) (bool, error) {
	if r.APIReader == nil {
		return true, nil
	}
	var live v1alpha1.APIKey
	if err := r.APIReader.Get(ctx, client.ObjectKeyFromObject(apiKey), &live); err != nil {
		return false, err
	}
	return live.ResourceVersion == apiKey.ResourceVersion, nil
}
