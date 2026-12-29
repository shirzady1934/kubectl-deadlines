// SPDX-License-Identifier: GPL-3.0-or-later

package cluster

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/shirzady1934/kubectl-deadlines/internal/wire"
)

// Follow streams a probe Job's pod log and sends each complete line to out.
// It reconnects from the last timestamp it saw; the Assembler drops the
// lines a reconnect replays. It returns when the final line arrives, when
// the pod has finished and its log is read, or when ctx ends.
func Follow(ctx context.Context, cs kubernetes.Interface, ns, job string, out func(*wire.Line), status func(string)) error {
	asm := wire.NewAssembler()
	var since *metav1.Time
	var pod string
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if pod == "" {
			pods, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: "job-name=" + job})
			if err == nil && len(pods.Items) > 0 {
				p := pods.Items[0]
				switch {
				case p.Status.Phase == corev1.PodPending && waitingReason(&p) != "":
					status(waitingReason(&p))
				case p.Status.Phase != corev1.PodPending:
					pod = p.Name
				}
				if p.Status.Phase == corev1.PodFailed && p.Status.Reason != "" {
					status("probe pod failed: " + p.Status.Reason + " " + p.Status.Message)
				}
			}
			if pod == "" {
				if !sleep(ctx, 2*time.Second) {
					return ctx.Err()
				}
				continue
			}
		}
		done, last, err := stream(ctx, cs, ns, pod, since, asm, out)
		if done {
			return nil
		}
		if last != nil {
			since = last
		}
		p, gerr := cs.CoreV1().Pods(ns).Get(ctx, pod, metav1.GetOptions{})
		if gerr == nil && (p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed) && err == nil {
			// the stream ended cleanly and the pod is gone: nothing more will come
			if n := asm.Flush(); n > 0 {
				status(fmt.Sprintf("%d lines incomplete", n))
			}
			return errors.New("probe ended without a final summary")
		}
		if !sleep(ctx, time.Second) {
			return ctx.Err()
		}
	}
}

func waitingReason(p *corev1.Pod) string {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse {
			return c.Reason + ": " + c.Message
		}
	}
	for _, cs := range p.Status.ContainerStatuses {
		if w := cs.State.Waiting; w != nil && w.Reason != "ContainerCreating" {
			return w.Reason + ": " + w.Message
		}
	}
	return ""
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func stream(ctx context.Context, cs kubernetes.Interface, ns, pod string, since *metav1.Time, asm *wire.Assembler,
	out func(*wire.Line)) (done bool, last *metav1.Time, err error) {
	req := cs.CoreV1().Pods(ns).GetLogs(pod, &corev1.PodLogOptions{Container: Container, Follow: true, Timestamps: true, SinceTime: since})
	rc, err := req.Stream(ctx)
	if err != nil {
		return false, nil, err
	}
	defer rc.Close()
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		ts, body, ok := strings.Cut(sc.Text(), " ")
		if !ok {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
			mt := metav1.NewTime(t)
			last = &mt
		}
		var l wire.Line
		if json.Unmarshal([]byte(body), &l) != nil {
			continue // a non-NDJSON line (a runtime error)
		}
		whole, ok := asm.Add(&l)
		if !ok {
			continue
		}
		out(whole)
		if whole.Type == "final" {
			return true, last, nil
		}
	}
	return false, last, sc.Err()
}
