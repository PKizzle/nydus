// Copyright (C) 2026 Nydus Developers. All rights reserved.
//
// SPDX-License-Identifier: (Apache-2.0 AND BSD-3-Clause)

//! A fake containerd for tests: Images.List/Get/Create/Update/Delete and
//! Content.Read/List served on a Unix socket by cyper-axum, as in production, so clients reach
//! it through [`crate::containerd_grpc::ContainerdChannel`]. `build.rs`
//! generates clients only, so the services are tonic's server traits
//! implemented by hand.

use std::collections::HashMap;
use std::future::{Ready, ready};
use std::path::Path;
use std::sync::{Arc, Mutex};

use tonic::{Code, Request, Response, Status};

use crate::containerd_api::services::content::v1::{
    ListContentRequest, ListContentResponse, ReadContentRequest, ReadContentResponse,
};
use crate::containerd_api::services::images::v1::{
    CreateImageRequest, CreateImageResponse, DeleteImageRequest, GetImageRequest, GetImageResponse,
    Image, ListImagesRequest, ListImagesResponse, UpdateImageRequest, UpdateImageResponse,
};
use crate::containerd_api::types::Descriptor;

/// What the fake containerd holds.
#[derive(Default)]
pub(crate) struct FakeContainerd {
    pub images: Vec<Image>,
    /// Content by digest: its bytes, or the status code Content.Read answers.
    /// A digest not listed answers NotFound.
    pub blobs: HashMap<String, Result<Vec<u8>, Code>>,
    /// Called with the image name after each Images.Delete that removed a record.
    pub on_delete: Option<DeleteHook>,
}

/// See [`FakeContainerd::on_delete`].
pub(crate) type DeleteHook = Arc<dyn Fn(&str) + Send + Sync>;

/// An image record named `name` whose target is `digest` of `media_type`.
pub(crate) fn image(name: &str, media_type: &str, digest: &str) -> Image {
    Image {
        name: name.to_string(),
        target: Some(Descriptor {
            media_type: media_type.to_string(),
            digest: digest.to_string(),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// The image records a served fake holds, shared with the test for inspection.
pub(crate) type Images = Arc<Mutex<Vec<Image>>>;

/// A unary RPC answered by a closure.
#[derive(Clone)]
struct Unary<F>(F);

impl<Req, Res, F> tonic::server::UnaryService<Req> for Unary<F>
where
    F: FnMut(Req) -> Result<Res, Status> + Clone,
{
    type Response = Res;
    type Future = Ready<Result<Response<Res>, Status>>;

    fn call(&mut self, request: Request<Req>) -> Self::Future {
        ready((self.0)(request.into_inner()).map(Response::new))
    }
}

fn list(images: &Images, _: ListImagesRequest) -> Result<ListImagesResponse, Status> {
    Ok(ListImagesResponse {
        images: images.lock().unwrap().clone(),
    })
}

fn get(images: &Images, request: GetImageRequest) -> Result<GetImageResponse, Status> {
    let name = request.name;
    match images.lock().unwrap().iter().find(|i| i.name == name) {
        Some(image) => Ok(GetImageResponse {
            image: Some(image.clone()),
        }),
        None => Err(Status::not_found(format!("image {name} not found"))),
    }
}

fn create(images: &Images, request: CreateImageRequest) -> Result<CreateImageResponse, Status> {
    let image = request.image.unwrap_or_default();
    let mut images = images.lock().unwrap();
    if images.iter().any(|i| i.name == image.name) {
        return Err(Status::already_exists(image.name));
    }
    images.push(image.clone());
    Ok(CreateImageResponse { image: Some(image) })
}

/// containerd's field-mask semantics: `target` and `labels` replace the field,
/// `labels.<key>` sets (or, absent from the request, removes) that one label.
/// A request image without a target is refused: containerd converts the whole
/// request image before applying the mask and crashes on a missing target.
fn update(images: &Images, request: UpdateImageRequest) -> Result<UpdateImageResponse, Status> {
    let new = request.image.unwrap_or_default();
    if new.target.is_none() {
        return Err(Status::internal(format!(
            "update of {} without a target would crash containerd",
            new.name
        )));
    }
    let mut images = images.lock().unwrap();
    let Some(image) = images.iter_mut().find(|i| i.name == new.name) else {
        return Err(Status::not_found(new.name));
    };
    for path in request.update_mask.map(|m| m.paths).unwrap_or_default() {
        match path.as_str() {
            "target" => image.target = new.target.clone(),
            "labels" => image.labels = new.labels.clone(),
            _ => match path.strip_prefix("labels.") {
                Some(key) => match new.labels.get(key) {
                    Some(value) => drop(image.labels.insert(key.to_string(), value.clone())),
                    None => drop(image.labels.remove(key)),
                },
                None => return Err(Status::invalid_argument(path)),
            },
        }
    }
    Ok(UpdateImageResponse {
        image: Some(image.clone()),
    })
}

fn delete(
    images: &Images,
    on_delete: Option<&(dyn Fn(&str) + Send + Sync)>,
    request: DeleteImageRequest,
) -> Result<(), Status> {
    let mut images = images.lock().unwrap();
    let before = images.len();
    images.retain(|i| {
        i.name != request.name
            || request.target.as_ref().is_some_and(|t| {
                i.target.as_ref().map(|d| d.digest.as_str()) != Some(t.digest.as_str())
            })
    });
    if images.len() == before {
        return Err(Status::not_found(request.name));
    }
    drop(images);
    if let Some(hook) = on_delete {
        hook(&request.name);
    }
    Ok(())
}

#[derive(Clone)]
struct ListContent;

type ListContentStream =
    futures::stream::Iter<std::vec::IntoIter<Result<ListContentResponse, Status>>>;

impl tonic::server::ServerStreamingService<ListContentRequest> for ListContent {
    type Response = ListContentResponse;
    type ResponseStream = ListContentStream;
    type Future = Ready<Result<Response<ListContentStream>, Status>>;

    /// Lists nothing: no test relies on a label filter matching.
    fn call(&mut self, _: Request<ListContentRequest>) -> Self::Future {
        ready(Ok(Response::new(futures::stream::iter(Vec::new()))))
    }
}

#[derive(Clone)]
struct Read(Arc<FakeContainerd>);

type ReadStream = futures::stream::Iter<std::vec::IntoIter<Result<ReadContentResponse, Status>>>;

impl tonic::server::ServerStreamingService<ReadContentRequest> for Read {
    type Response = ReadContentResponse;
    type ResponseStream = ReadStream;
    type Future = Ready<Result<Response<ReadStream>, Status>>;

    fn call(&mut self, request: Request<ReadContentRequest>) -> Self::Future {
        let digest = request.into_inner().digest;
        let data = match self.0.blobs.get(&digest) {
            Some(Ok(data)) => data.clone(),
            Some(Err(code)) => return ready(Err(Status::new(*code, format!("read {digest}")))),
            None => return ready(Err(Status::not_found(format!("{digest} not found")))),
        };
        let chunk = ReadContentResponse { offset: 0, data };
        ready(Ok(Response::new(futures::stream::iter(vec![Ok(chunk)]))))
    }
}

/// Serve `fake` on `socket` from a detached thread; returns once it listens,
/// with the image records it serves.
pub(crate) fn serve(socket: &Path, fake: FakeContainerd) -> Images {
    use axum::extract::Request as HttpRequest;
    use axum::routing::post;
    use tonic::server::Grpc;
    use tonic_prost::ProstCodec;

    let images: Images = Arc::new(Mutex::new(fake.images.clone()));
    let served = images.clone();
    let on_delete = fake.on_delete.clone();
    let fake = Arc::new(fake);
    let socket = socket.to_path_buf();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        compio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let listener = compio::net::UnixListener::bind(&socket).await.unwrap();
                let read = Read(fake);
                macro_rules! unary {
                    ($handler:ident) => {{
                        let images = images.clone();
                        let service = Unary(move |request| $handler(&images, request));
                        post(|req: HttpRequest| async move {
                            Grpc::new(ProstCodec::default()).unary(service, req).await
                        })
                    }};
                }
                let app = axum::Router::new()
                    .route("/containerd.services.images.v1.Images/List", unary!(list))
                    .route("/containerd.services.images.v1.Images/Get", unary!(get))
                    .route(
                        "/containerd.services.images.v1.Images/Create",
                        unary!(create),
                    )
                    .route(
                        "/containerd.services.images.v1.Images/Update",
                        unary!(update),
                    )
                    .route("/containerd.services.images.v1.Images/Delete", {
                        let images = images.clone();
                        let service =
                            Unary(move |request| delete(&images, on_delete.as_deref(), request));
                        post(|req: HttpRequest| async move {
                            Grpc::new(ProstCodec::default()).unary(service, req).await
                        })
                    })
                    .route(
                        "/containerd.services.content.v1.Content/List",
                        post(|req: HttpRequest| async move {
                            Grpc::new(ProstCodec::default())
                                .server_streaming(ListContent, req)
                                .await
                        }),
                    )
                    .route(
                        "/containerd.services.content.v1.Content/Read",
                        post(|req: HttpRequest| async move {
                            Grpc::new(ProstCodec::default())
                                .server_streaming(read, req)
                                .await
                        }),
                    );
                ready_tx.send(()).unwrap();
                cyper_axum::serve(listener, app.into_make_service())
                    .await
                    .unwrap();
            });
    });
    ready_rx.recv().unwrap();
    served
}

/// A containerd config whose socket is `socket` and content root `root`.
pub(crate) fn config(socket: &Path, root: &Path) -> crate::config::ContainerdConfig {
    crate::config::ContainerdConfig {
        address: Some(socket.to_path_buf()),
        namespace: "k8s.io".to_string(),
        content_root: Some(root.to_path_buf()),
        hosts_dir: None,
    }
}
