// SPDX-License-Identifier: GPL-3.0-or-later

package cluster

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"
)

// Objects decodes multi-document YAML into objects, in order.
func Objects(docs []byte) ([]*unstructured.Unstructured, error) {
	var objs []*unstructured.Unstructured
	dec := yaml.NewYAMLOrJSONDecoder(bytes.NewReader(docs), 4096)
	for {
		var o unstructured.Unstructured
		if err := dec.Decode(&o.Object); err != nil {
			if errors.Is(err, io.EOF) {
				return objs, nil
			}
			return nil, err
		}
		if len(o.Object) > 0 {
			objs = append(objs, &o)
		}
	}
}

// clients is a dynamic client and a REST mapper for rc.
func clients(rc *rest.Config) (*dynamic.DynamicClient, meta.RESTMapper, error) {
	dc, err := discovery.NewDiscoveryClientForConfig(rc)
	if err != nil {
		return nil, nil, err
	}
	dyn, err := dynamic.NewForConfig(rc)
	if err != nil {
		return nil, nil, err
	}
	return dyn, restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(dc)), nil
}

func resourceFor(dyn *dynamic.DynamicClient, mapper meta.RESTMapper, o *unstructured.Unstructured) (dynamic.ResourceInterface, error) {
	gvk := o.GroupVersionKind()
	m, err := mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", gvk.Kind, o.GetName(), err)
	}
	if m.Scope.Name() == meta.RESTScopeNameNamespace {
		return dyn.Resource(m.Resource).Namespace(o.GetNamespace()), nil
	}
	return dyn.Resource(m.Resource), nil
}

// Item is an object to apply, the field manager that applies it, and what
// its line names besides the object (a key of it).
type Item struct {
	Obj     *unstructured.Unstructured
	Manager string
	Part    string
}

// Apply creates or updates the objects with server-side apply, each as its
// manager, in order, and returns one line per object. In a dry run an object
// in a namespace that the same items create and that does not exist yet is
// not sent (the API server refuses it): its line says so.
func Apply(ctx context.Context, rc *rest.Config, items []Item, dryRun bool) ([]string, error) {
	dyn, mapper, err := clients(rc)
	if err != nil {
		return nil, err
	}
	suffix := ""
	missing := map[ /*namespace*/ string]bool{}
	if dryRun {
		suffix = " (dry run)"
		nsRes := dyn.Resource(corev1.SchemeGroupVersion.WithResource("namespaces"))
		for _, it := range items {
			if it.Obj.GetKind() == "Namespace" {
				_, err := nsRes.Get(ctx, it.Obj.GetName(), metav1.GetOptions{})
				missing[it.Obj.GetName()] = apierrors.IsNotFound(err)
			}
		}
	}
	var done []string
	for _, it := range items {
		o := it.Obj
		what := o.GetKind() + " " + name(o)
		if it.Part != "" {
			what += " " + it.Part
		}
		if missing[o.GetNamespace()] {
			done = append(done, fmt.Sprintf("%s not checked: its namespace does not exist yet%s", what, suffix))
			continue
		}
		r, err := resourceFor(dyn, mapper, o)
		if err != nil {
			return done, err
		}
		opts := metav1.ApplyOptions{FieldManager: it.Manager, Force: true}
		if dryRun {
			opts.DryRun = []string{metav1.DryRunAll}
		}
		if _, err := r.Apply(ctx, o.GetName(), o, opts); err != nil {
			return done, fmt.Errorf("apply %s %s: %w", o.GetKind(), o.GetName(), err)
		}
		done = append(done, fmt.Sprintf("%s applied%s", what, suffix))
	}
	return done, nil
}

// Delete deletes the objects, last first, and returns one line per object;
// one already gone is reported as such.
func Delete(ctx context.Context, rc *rest.Config, objs []*unstructured.Unstructured, dryRun bool) ([]string, error) {
	dyn, mapper, err := clients(rc)
	if err != nil {
		return nil, err
	}
	opts, suffix := metav1.DeleteOptions{}, ""
	if dryRun {
		opts.DryRun, suffix = []string{metav1.DryRunAll}, " (dry run)"
	}
	var done []string
	for _, o := range slices.Backward(objs) {
		r, err := resourceFor(dyn, mapper, o)
		if err != nil {
			return done, err
		}
		switch err := r.Delete(ctx, o.GetName(), opts); {
		case apierrors.IsNotFound(err):
			done = append(done, fmt.Sprintf("%s %s already gone%s", o.GetKind(), name(o), suffix))
		case err != nil:
			return done, fmt.Errorf("delete %s %s: %w", o.GetKind(), o.GetName(), err)
		default:
			done = append(done, fmt.Sprintf("%s %s deleted%s", o.GetKind(), name(o), suffix))
		}
	}
	return done, nil
}

func name(o *unstructured.Unstructured) string {
	if ns := o.GetNamespace(); ns != "" {
		return ns + "/" + o.GetName()
	}
	return o.GetName()
}
