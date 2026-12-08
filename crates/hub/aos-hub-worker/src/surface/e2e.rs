//! End-to-end Durable Object JS-shape assertions for the R2 adapter (`do-e2e` feature).

use anyhow::{Context as _, Result};
use aos_hub_model::storage::{MultipartAbortOutcome, PartTag};

use crate::r2_adapter::{R2Contract, R2ListObject};

use super::r2::{r2_body_stream, r2_get_range, WorkerR2BucketAdapter};

pub(crate) async fn e2e_assert_r2_js_shape() -> Result<()> {
    use std::cell::RefCell;
    use std::rc::Rc;

    use futures_util::TryStreamExt as _;
    use js_sys::{Array, Object, Promise, Reflect, Uint8Array};
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::JsValue;

    fn set_method(target: &Object, name: &str, value: &JsValue) -> Result<()> {
        Reflect::set(target, &JsValue::from_str(name), value)
            .map(|_| ())
            .map_err(|error| anyhow::anyhow!("R2 JS fixture {name}: {error:?}"))
    }

    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let bucket = Object::new();

    let put_calls = Rc::clone(&calls);
    let put = Closure::wrap(Box::new(move |key: JsValue, body: JsValue| -> JsValue {
        let bytes = Uint8Array::new(&body).to_vec();
        put_calls.borrow_mut().push(format!(
            "put:{}:{bytes:?}",
            key.as_string().unwrap_or_default()
        ));
        Promise::resolve(&JsValue::UNDEFINED).into()
    }) as Box<dyn FnMut(JsValue, JsValue) -> JsValue>);
    set_method(&bucket, "put", put.as_ref())?;

    let delete_calls = Rc::clone(&calls);
    let delete = Closure::wrap(Box::new(move |key: JsValue| -> JsValue {
        delete_calls
            .borrow_mut()
            .push(format!("delete:{}", key.as_string().unwrap_or_default()));
        Promise::resolve(&JsValue::UNDEFINED).into()
    }) as Box<dyn FnMut(JsValue) -> JsValue>);
    set_method(&bucket, "delete", delete.as_ref())?;

    let list_calls = Rc::clone(&calls);
    let list = Closure::wrap(Box::new(move |options: JsValue| -> JsValue {
        let prefix = Reflect::get(&options, &JsValue::from_str("prefix"))
            .ok()
            .and_then(|value| value.as_string())
            .unwrap_or_default();
        let cursor_key = JsValue::from_str("cursor");
        let cursor = if Reflect::has(&options, &cursor_key).unwrap_or(true) {
            Reflect::get(&options, &cursor_key)
                .ok()
                .and_then(|value| value.as_string())
                .unwrap_or_else(|| "<non-string>".to_string())
        } else {
            "<absent>".to_string()
        };
        let limit = Reflect::get(&options, &JsValue::from_str("limit"))
            .ok()
            .and_then(|value| value.as_f64())
            .unwrap_or_default() as u32;
        list_calls
            .borrow_mut()
            .push(format!("list:{prefix}:{cursor}:{limit}"));
        let object = Object::new();
        let listed = Object::new();
        let _ = Reflect::set(
            &listed,
            &JsValue::from_str("key"),
            &JsValue::from_str("fixture/object"),
        );
        let _ = Reflect::set(&listed, &JsValue::from_str("size"), &JsValue::from_f64(3.0));
        let _ = Reflect::set(
            &listed,
            &JsValue::from_str("etag"),
            &JsValue::from_str("fixture-etag"),
        );
        let _ = Reflect::set(
            &listed,
            &JsValue::from_str("version"),
            &JsValue::from_str("fixture-upload-version"),
        );
        let objects = Array::new();
        objects.push(&listed);
        let _ = Reflect::set(&object, &JsValue::from_str("objects"), &objects);
        let _ = Reflect::set(
            &object,
            &JsValue::from_str("truncated"),
            &JsValue::from_bool(true),
        );
        let _ = Reflect::set(
            &object,
            &JsValue::from_str("cursor"),
            &JsValue::from_str("cursor-2"),
        );
        Promise::resolve(&object).into()
    }) as Box<dyn FnMut(JsValue) -> JsValue>);
    set_method(&bucket, "list", list.as_ref())?;

    let head_calls = Rc::clone(&calls);
    let head = Closure::wrap(Box::new(move |key: JsValue| -> JsValue {
        head_calls
            .borrow_mut()
            .push(format!("head:{}", key.as_string().unwrap_or_default()));
        let object = Object::new();
        let _ = Reflect::set(&object, &JsValue::from_str("size"), &JsValue::from_f64(3.0));
        let _ = Reflect::set(
            &object,
            &JsValue::from_str("etag"),
            &JsValue::from_str("fixture-etag"),
        );
        let _ = Reflect::set(
            &object,
            &JsValue::from_str("version"),
            &JsValue::from_str("fixture-upload-version"),
        );
        Promise::resolve(&object).into()
    }) as Box<dyn FnMut(JsValue) -> JsValue>);
    set_method(&bucket, "head", head.as_ref())?;

    let buffer_calls = Rc::clone(&calls);
    let array_buffer = Closure::wrap(Box::new(move || -> JsValue {
        buffer_calls.borrow_mut().push("arrayBuffer".to_string());
        let bytes = Uint8Array::from(&[1_u8, 2, 3][..]);
        let buffer: JsValue = bytes.buffer().into();
        Promise::resolve(&buffer).into()
    }) as Box<dyn FnMut() -> JsValue>);
    let body = Object::new();
    set_method(&body, "arrayBuffer", array_buffer.as_ref())?;
    let get_calls = Rc::clone(&calls);
    let get_body = body.clone();
    let get = Closure::wrap(Box::new(move |key: JsValue, options: JsValue| -> JsValue {
        let rendered_range = if options.is_undefined() {
            "<absent>".to_string()
        } else {
            let range =
                Reflect::get(&options, &JsValue::from_str("range")).unwrap_or(JsValue::UNDEFINED);
            let offset = Reflect::get(&range, &JsValue::from_str("offset"))
                .ok()
                .and_then(|value| value.as_f64())
                .unwrap_or_default() as u64;
            let length = Reflect::get(&range, &JsValue::from_str("length"))
                .ok()
                .and_then(|value| value.as_f64())
                .unwrap_or_default() as u64;
            let suffix = Reflect::has(&range, &JsValue::from_str("suffix")).unwrap_or(true);
            format!("{offset}:{length}:suffix={suffix}")
        };
        get_calls.borrow_mut().push(format!(
            "get:{}:{rendered_range}",
            key.as_string().unwrap_or_default()
        ));
        Promise::resolve(&get_body).into()
    }) as Box<dyn FnMut(JsValue, JsValue) -> JsValue>);
    set_method(&bucket, "get", get.as_ref())?;

    let create_calls = Rc::clone(&calls);
    let create = Closure::wrap(Box::new(move |key: JsValue| -> JsValue {
        create_calls.borrow_mut().push(format!(
            "createMultipartUpload:{}",
            key.as_string().unwrap_or_default()
        ));
        let upload = Object::new();
        let _ = Reflect::set(
            &upload,
            &JsValue::from_str("uploadId"),
            &JsValue::from_str("upload-1"),
        );
        Promise::resolve(&upload).into()
    }) as Box<dyn FnMut(JsValue) -> JsValue>);
    set_method(&bucket, "createMultipartUpload", create.as_ref())?;

    let part_calls = Rc::clone(&calls);
    let upload_part = Closure::wrap(Box::new(
        move |part_number: JsValue, body: JsValue| -> JsValue {
            let bytes = Uint8Array::new(&body).to_vec();
            part_calls.borrow_mut().push(format!(
                "uploadPart:{}:{bytes:?}",
                part_number.as_f64().unwrap_or_default() as u32
            ));
            let part = Object::new();
            let _ = Reflect::set(
                &part,
                &JsValue::from_str("etag"),
                &JsValue::from_str("etag-2"),
            );
            Promise::resolve(&part).into()
        },
    ) as Box<dyn FnMut(JsValue, JsValue) -> JsValue>);

    let complete_calls = Rc::clone(&calls);
    let complete = Closure::wrap(Box::new(move |parts: JsValue| -> JsValue {
        let parts = Array::from(&parts);
        let rendered = parts
            .iter()
            .map(|part| {
                let number = Reflect::get(&part, &JsValue::from_str("partNumber"))
                    .ok()
                    .and_then(|value| value.as_f64())
                    .unwrap_or_default() as u32;
                let etag = Reflect::get(&part, &JsValue::from_str("etag"))
                    .ok()
                    .and_then(|value| value.as_string())
                    .unwrap_or_default();
                format!("{number}:{etag}")
            })
            .collect::<Vec<_>>()
            .join(",");
        complete_calls
            .borrow_mut()
            .push(format!("complete:[{rendered}]"));
        let object = Object::new();
        let _ = Reflect::set(
            &object,
            &JsValue::from_str("etag"),
            &JsValue::from_str("\"completed-etag\""),
        );
        Promise::resolve(&object).into()
    }) as Box<dyn FnMut(JsValue) -> JsValue>);

    let abort_calls = Rc::clone(&calls);
    let abort = Closure::wrap(Box::new(move || -> JsValue {
        abort_calls.borrow_mut().push("abort".to_string());
        Promise::resolve(&JsValue::UNDEFINED).into()
    }) as Box<dyn FnMut() -> JsValue>);

    let upload = Object::new();
    set_method(&upload, "uploadPart", upload_part.as_ref())?;
    set_method(&upload, "complete", complete.as_ref())?;
    set_method(&upload, "abort", abort.as_ref())?;
    let resume_calls = Rc::clone(&calls);
    let resumed_upload = upload.clone();
    let resume = Closure::wrap(
        Box::new(move |key: JsValue, upload_id: JsValue| -> JsValue {
            resume_calls.borrow_mut().push(format!(
                "resumeMultipartUpload:{}:{}",
                key.as_string().unwrap_or_default(),
                upload_id.as_string().unwrap_or_default()
            ));
            resumed_upload.clone().into()
        }) as Box<dyn FnMut(JsValue, JsValue) -> JsValue>,
    );
    set_method(&bucket, "resumeMultipartUpload", resume.as_ref())?;

    let bucket_value: JsValue = bucket.into();
    let contract = R2Contract::new(WorkerR2BucketAdapter {
        bucket: bucket_value.clone(),
    });
    contract.put("fixture/object", &[1, 2, 3]).await?;
    contract.delete("fixture/deleted").await?;
    let first_page = contract.list("fixture/", None, 2).await?;
    anyhow::ensure!(
        first_page.objects
            == vec![R2ListObject {
                key: "fixture/object".into(),
                size: 3,
                etag: "\"fixture-etag\"".into(),
                version: "fixture-upload-version".into(),
            }]
            && first_page.cursor.as_deref() == Some("cursor-2"),
        "R2 first list response shape did not round-trip: objects={:?}, cursor={:?}",
        first_page.objects,
        first_page.cursor
    );
    let page = contract.list("fixture/", Some("cursor-1"), 2).await?;
    anyhow::ensure!(
        page.objects
            == vec![R2ListObject {
                key: "fixture/object".into(),
                size: 3,
                etag: "\"fixture-etag\"".into(),
                version: "fixture-upload-version".into(),
            }]
            && page.cursor.as_deref() == Some("cursor-2"),
        "R2 list response shape did not round-trip"
    );
    anyhow::ensure!(
        contract.read_bounded("fixture/object", 3).await? == Some(vec![1, 2, 3]),
        "R2 HEAD/get/arrayBuffer shape did not round-trip"
    );
    anyhow::ensure!(
        r2_get_range(&bucket_value, "fixture/object", 7, 11)
            .await?
            .is_some(),
        "R2 ranged get response shape did not round-trip"
    );
    let response: worker::web_sys::Response = worker::Response::from_bytes(vec![7, 8, 9])?.into();
    let body = response
        .body()
        .context("workerd fixture response returned no ReadableStream")?;
    let streamed = r2_body_stream(body.into())?.try_concat().await?;
    anyhow::ensure!(
        streamed == vec![7, 8, 9],
        "R2 ReadableStream body did not round-trip through worker-rs"
    );
    anyhow::ensure!(
        contract.create_multipart("fixture/object").await? == "upload-1",
        "R2 createMultipartUpload response shape did not round-trip"
    );
    let part = contract
        .upload_part("fixture/object", "upload-1", 2, &[4, 5])
        .await?;
    contract
        .complete_multipart(
            "fixture/object",
            "upload-1",
            &[
                part,
                PartTag {
                    part_number: 1,
                    etag: "etag-1".to_string(),
                },
            ],
        )
        .await?;
    anyhow::ensure!(
        contract
            .abort_multipart("fixture/object", "upload-1")
            .await?
            == MultipartAbortOutcome::Aborted,
        "R2 abort promise did not round-trip"
    );

    let expected = vec![
        "put:fixture/object:[1, 2, 3]",
        "delete:fixture/deleted",
        "list:fixture/:<absent>:2",
        "list:fixture/:cursor-1:2",
        "head:fixture/object",
        "get:fixture/object:<absent>",
        "arrayBuffer",
        "get:fixture/object:7:11:suffix=false",
        "createMultipartUpload:fixture/object",
        "resumeMultipartUpload:fixture/object:upload-1",
        "uploadPart:2:[4, 5]",
        "resumeMultipartUpload:fixture/object:upload-1",
        "complete:[1:etag-1,2:etag-2]",
        "resumeMultipartUpload:fixture/object:upload-1",
        "abort",
    ];
    let actual = calls.borrow().clone();
    anyhow::ensure!(
        actual.iter().map(String::as_str).eq(expected),
        "production R2 adapter emitted the wrong JavaScript call shape: {:?}",
        actual
    );
    Ok(())
}
