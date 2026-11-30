//! The blob uploads' specification, run against every adapter.

use vauban_storage::contract::{BlobStore, BlobUploads, Stored, UploadError, UploadId};

use crate::support::{LARGER_THAN_ONE_PART, blob, read_back};

pub async fn an_upload_in_one_piece_becomes_a_blob(store: &(impl BlobStore + BlobUploads)) {
    let (digest, content) = blob(1024);
    let upload = store.start().await.unwrap();
    store.append(upload, 0, content.as_slice()).await.unwrap();
    assert_eq!(
        store.finish(upload, &digest).await.unwrap(),
        Stored::Written
    );
    assert_eq!(read_back(store, &digest).await, Some(content));
}

pub async fn an_upload_in_several_pieces_becomes_a_blob(store: &(impl BlobStore + BlobUploads)) {
    let (digest, content) = blob(3000);
    let upload = store.start().await.unwrap();
    store.append(upload, 0, &content[..1000]).await.unwrap();
    store
        .append(upload, 1000, &content[1000..2000])
        .await
        .unwrap();
    store.append(upload, 2000, &content[2000..]).await.unwrap();
    store.finish(upload, &digest).await.unwrap();
    assert_eq!(read_back(store, &digest).await, Some(content));
}

pub async fn an_upload_of_a_piece_larger_than_one_part_becomes_a_blob(
    store: &(impl BlobStore + BlobUploads),
) {
    let (digest, content) = blob(LARGER_THAN_ONE_PART);
    let upload = store.start().await.unwrap();
    store.append(upload, 0, content.as_slice()).await.unwrap();
    store.finish(upload, &digest).await.unwrap();
    assert_eq!(read_back(store, &digest).await, Some(content));
}

pub async fn tells_how_many_bytes_an_upload_has_received(store: &(impl BlobStore + BlobUploads)) {
    let upload = store.start().await.unwrap();
    assert_eq!(store.received(upload).await.unwrap(), 0);
    let total = store
        .append(upload, 0, [0u8; 700].as_slice())
        .await
        .unwrap();
    assert_eq!(total, 700);
    assert_eq!(store.received(upload).await.unwrap(), 700);
}

pub async fn refuses_a_piece_out_of_order_naming_the_offset_it_expects(
    store: &(impl BlobStore + BlobUploads),
) {
    let upload = store.start().await.unwrap();
    store
        .append(upload, 0, [0u8; 100].as_slice())
        .await
        .unwrap();
    let refused = store.append(upload, 50, [0u8; 100].as_slice()).await;
    assert!(matches!(
        refused,
        Err(UploadError::OutOfOrder { expected: 100 })
    ));
}

pub async fn refuses_to_finish_bytes_that_do_not_match_the_digest(
    store: &(impl BlobStore + BlobUploads),
) {
    let (digest, _) = blob(1024);
    let (_, other_content) = blob(1024);
    let upload = store.start().await.unwrap();
    store
        .append(upload, 0, other_content.as_slice())
        .await
        .unwrap();
    let refused = store.finish(upload, &digest).await;
    assert!(matches!(refused, Err(UploadError::Store(_))));
    assert!(!store.exists(&digest).await.unwrap());
}

pub async fn a_finished_upload_takes_no_more_bytes(store: &(impl BlobStore + BlobUploads)) {
    let (digest, content) = blob(1024);
    let upload = store.start().await.unwrap();
    store.append(upload, 0, content.as_slice()).await.unwrap();
    store.finish(upload, &digest).await.unwrap();
    let refused = store.append(upload, 1024, [0u8; 1].as_slice()).await;
    assert!(matches!(refused, Err(UploadError::UnknownUpload)));
}

pub async fn a_cancelled_upload_is_gone(store: &(impl BlobStore + BlobUploads)) {
    let upload = store.start().await.unwrap();
    store.append(upload, 0, [0u8; 10].as_slice()).await.unwrap();
    store.cancel(upload).await.unwrap();
    assert!(matches!(
        store.received(upload).await,
        Err(UploadError::UnknownUpload)
    ));
}

pub async fn refuses_an_upload_it_never_started(store: &(impl BlobStore + BlobUploads)) {
    let refused = store.received(UploadId::new()).await;
    assert!(matches!(refused, Err(UploadError::UnknownUpload)));
}

/// One test per behaviour of the uploads' specification, for the store `$open` returns.
#[macro_export]
macro_rules! blob_uploads_specification {
    ($open:expr) => {
        $crate::blob_uploads_specification!(@tests $open;
            an_upload_in_one_piece_becomes_a_blob,
            an_upload_in_several_pieces_becomes_a_blob,
            an_upload_of_a_piece_larger_than_one_part_becomes_a_blob,
            tells_how_many_bytes_an_upload_has_received,
            refuses_a_piece_out_of_order_naming_the_offset_it_expects,
            refuses_to_finish_bytes_that_do_not_match_the_digest,
            a_finished_upload_takes_no_more_bytes,
            a_cancelled_upload_is_gone,
            refuses_an_upload_it_never_started,
        );
    };
    (@tests $open:expr; $($behaviour:ident),* $(,)?) => {
        mod uploads {
            use super::*;
            $(
                #[tokio::test]
                async fn $behaviour() {
                    let (store, _guard) = $open.await;
                    upload_support::$behaviour(&store).await;
                }
            )*
        }
    };
}
