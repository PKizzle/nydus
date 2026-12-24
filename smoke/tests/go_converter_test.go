// Copyright 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

package tests

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/containerd/containerd/v2/plugins/content/local"
	"github.com/containerd/nydus-snapshotter/pkg/converter"
	convertertool "github.com/containerd/nydus-snapshotter/pkg/converter/tool"
	"github.com/opencontainers/go-digest"
	"github.com/stretchr/testify/require"

	"github.com/dragonflyoss/nydus/smoke/tests/texture"
	"github.com/dragonflyoss/nydus/smoke/tests/tool"
	"github.com/dragonflyoss/nydus/smoke/tests/tool/test"
)

const (
	envGoConverterChild = "GO_CONVERTER_CHILD"
	// Read by the converter: pack from an extracted directory instead of a tar stream.
	envDisableTar2Rafs = "NYDUS_DISABLE_TAR2RAFS"
)

// GoConverterTestSuite drives nydus-image through nydus-snapshotter's pkg/converter, the library
// nerdctl, BuildKit and acceleration-service embed.
type GoConverterTestSuite struct{}

type goConverterCase struct {
	name      string
	pack      converter.PackOption
	gzip      bool
	directory bool
	chunkDict bool
}

func (g *GoConverterTestSuite) TestConvert() test.Generator {
	cases := []goConverterCase{
		{name: "default"},
		{name: "none", pack: converter.PackOption{Compressor: "none"}},
		{name: "lz4_block", pack: converter.PackOption{Compressor: "lz4_block", ChunkSize: "0x200000"}},
		{name: "batch", pack: converter.PackOption{BatchSize: "0x100000"}},
		{name: "encrypt", pack: converter.PackOption{Encrypt: true}},
		{name: "batch_encrypt", pack: converter.PackOption{BatchSize: "0x100000", Encrypt: true}},
		{name: "directory", directory: true},
		{name: "chunk_dict", chunkDict: true},
		{name: "oci_ref_tar", pack: converter.PackOption{OCIRef: true}},
		{name: "oci_ref_gzip", pack: converter.PackOption{OCIRef: true}, gzip: true},
	}

	return func() (string, test.Case) {
		if len(cases) == 0 {
			return "", nil
		}
		c := cases[0]
		cases = cases[1:]
		return c.name, func(t *testing.T) {
			if os.Getenv(envGoConverterChild) == "" {
				runGoConverterChild(t, c)
				return
			}
			g.testConvert(t, c)
		}
	}
}

// The converter detects the builder's features once per process and refuses a different feature
// set afterwards, so every case runs in its own process.
func runGoConverterChild(t *testing.T, c goConverterCase) {
	cmd := exec.Command(os.Args[0], "-test.v", "-test.run", "^TestGoConverter$/^"+regexp.QuoteMeta(c.name)+"$")
	cmd.Env = append(os.Environ(), envGoConverterChild+"=1", "DISABLE_REGISTRY=1", envDisableTar2Rafs+"=")
	if c.directory {
		cmd.Env = append(cmd.Env, envDisableTar2Rafs+"=1")
	}
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))
	// A filter that matches no test also exits with 0.
	require.Contains(t, string(output), "--- PASS: "+t.Name()+" ")
}

func (g *GoConverterTestSuite) testConvert(t *testing.T, c goConverterCase) {
	ctx := tool.DefaultContext(t)
	ctx.PrepareWorkDir(t)
	defer ctx.Destroy(t)

	opt := c.pack
	opt.BuilderPath = ctx.Binary.Builder
	opt.WorkDir = ctx.Env.WorkDir
	opt.FsVersion = ctx.Build.FSVersion
	mergeOpt := converter.MergeOption{
		BuilderPath: opt.BuilderPath,
		WorkDir:     opt.WorkDir,
		FsVersion:   opt.FsVersion,
		OCIRef:      opt.OCIRef,
	}
	requireBuilderFeatures(t, opt, c.directory)

	var expected []digest.Digest
	if c.chunkDict {
		dict := texture.MakeChunkDictLayer(t, filepath.Join(ctx.Env.WorkDir, "source-dict"))
		dictLayer := g.pack(t, ctx, dict, opt, false)
		actual, bootstrap := g.merge(t, ctx, mergeOpt, []converter.Layer{dictLayer})
		require.Equal(t, []digest.Digest{dictLayer.Digest}, actual)
		opt.ChunkDictPath = bootstrap
		mergeOpt.ChunkDictPath = bootstrap
		expected = append(expected, dictLayer.Digest)
	}

	lower := texture.MakeLowerLayer(t, filepath.Join(ctx.Env.WorkDir, "source-lower"))
	upper := texture.MakeUpperLayer(t, filepath.Join(ctx.Env.WorkDir, "source-upper"))
	var layers []converter.Layer
	for _, source := range []*tool.Layer{lower, upper} {
		layer := g.pack(t, ctx, source, opt, c.gzip)
		// The library unpacks a layer from its bootstrap and file data alone. An OCI reference
		// layer holds no file data, a chunk dict keeps some of it in another layer, and batch
		// chunks need the blob meta.
		if !opt.OCIRef && !c.chunkDict && opt.BatchSize == "" {
			for _, stream := range []bool{false, true} {
				g.unpack(t, ctx, source, layer, stream)
			}
		}
		if layer.OriginalDigest != nil {
			expected = append(expected, *layer.OriginalDigest)
		} else {
			expected = append(expected, layer.Digest)
		}
		layers = append(layers, layer)
	}

	actual, bootstrap := g.merge(t, ctx, mergeOpt, layers)
	require.Equal(t, expected, actual)

	ctx.Env.BootstrapPath = bootstrap
	tool.Verify(t, *ctx, lower.Overlay(t, upper).FileTree)
}

// requireBuilderFeatures fails when the library misses a feature in the output of `nydus-image
// create -h`: it then only logs a warning and converts without the feature.
func requireBuilderFeatures(t *testing.T, opt converter.PackOption, directory bool) {
	required := convertertool.NewFeatures(convertertool.FeatureTar2Rafs)
	if opt.BatchSize != "" {
		required.Add(convertertool.FeatureBatchSize)
	}
	if opt.Encrypt {
		required.Add(convertertool.FeatureEncrypt)
	}
	detected, err := convertertool.DetectFeatures(opt.BuilderPath, required, convertertool.GetHelp)
	require.NoError(t, err)

	expected := convertertool.NewFeatures()
	for feature := range required {
		if feature != convertertool.FeatureTar2Rafs || !directory {
			expected.Add(feature)
		}
	}
	require.Equal(t, expected, detected)
}

func (g *GoConverterTestSuite) pack(t *testing.T, ctx *tool.Context, source *tool.Layer, opt converter.PackOption, compress bool) converter.Layer {
	source.RecordFileTree(t)
	ociTar := source.ToOCITar(t)
	defer func() { _ = ociTar.Close() }()

	var ociBlob bytes.Buffer
	if compress {
		gzipWriter := gzip.NewWriter(&ociBlob)
		_, err := io.Copy(gzipWriter, ociTar)
		require.NoError(t, err)
		require.NoError(t, gzipWriter.Close())
	} else {
		_, err := io.Copy(&ociBlob, ociTar)
		require.NoError(t, err)
	}

	var nydusBlob bytes.Buffer
	writer, err := converter.Pack(context.Background(), &nydusBlob, opt)
	require.NoError(t, err)
	_, err = io.Copy(writer, bytes.NewReader(ociBlob.Bytes()))
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	layer := converter.Layer{Digest: writeBlob(t, ctx, nydusBlob.Bytes())}
	if opt.OCIRef {
		original := writeBlob(t, ctx, ociBlob.Bytes())
		layer.OriginalDigest = &original
	}
	return layer
}

func (g *GoConverterTestSuite) unpack(t *testing.T, ctx *tool.Context, source *tool.Layer, layer converter.Layer, stream bool) {
	reader, err := local.OpenReader(filepath.Join(ctx.Env.BlobDir, layer.Digest.Encoded()))
	require.NoError(t, err)
	defer func() { _ = reader.Close() }()

	name := fmt.Sprintf("unpacked-%s-%t", layer.Digest.Encoded(), stream)
	tarFile, err := os.Create(filepath.Join(ctx.Env.WorkDir, name+".tar"))
	require.NoError(t, err)
	defer func() { _ = tarFile.Close() }()
	require.NoError(t, converter.Unpack(context.Background(), reader, tarFile, converter.UnpackOption{
		BuilderPath: ctx.Binary.Builder,
		WorkDir:     ctx.Env.WorkDir,
		Stream:      stream,
	}))

	dir := filepath.Join(ctx.Env.WorkDir, name)
	unpacked := tool.NewLayer(t, dir)
	tool.Run(t, fmt.Sprintf("tar --xattrs --xattrs-include='*' --numeric-owner -xpf %s -C %s", tarFile.Name(), dir))
	unpacked.RecordFileTree(t)
	require.Len(t, unpacked.FileTree, len(source.FileTree))
	for path, file := range source.FileTree {
		require.Contains(t, unpacked.FileTree, path)
		file.Compare(t, unpacked.FileTree[path])
	}
}

func (g *GoConverterTestSuite) merge(t *testing.T, ctx *tool.Context, opt converter.MergeOption, layers []converter.Layer) ([]digest.Digest, string) {
	for idx := range layers {
		reader, err := local.OpenReader(filepath.Join(ctx.Env.BlobDir, layers[idx].Digest.Encoded()))
		require.NoError(t, err)
		defer func() { _ = reader.Close() }()
		layers[idx].ReaderAt = reader
	}

	bootstrap, err := os.CreateTemp(ctx.Env.WorkDir, "bootstrap-")
	require.NoError(t, err)
	defer func() { _ = bootstrap.Close() }()
	digests, err := converter.Merge(context.Background(), layers, bootstrap, opt)
	require.NoError(t, err)

	return digests, bootstrap.Name()
}

func writeBlob(t *testing.T, ctx *tool.Context, data []byte) digest.Digest {
	blobDigest := digest.FromBytes(data)
	require.NoError(t, os.WriteFile(filepath.Join(ctx.Env.BlobDir, blobDigest.Encoded()), data, 0644))
	return blobDigest
}

func TestGoConverter(t *testing.T) {
	test.Run(t, &GoConverterTestSuite{})
}
