use lopdf::{Document, Object, Stream, dictionary};

const MAX_DIMENSION: u32 = 12_000;
const MAX_PIXELS: u64 = 80_000_000;
const MAX_PDF_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum PdfAssemblyError {
    #[error("at least one image is required")]
    Empty,
    #[error("image decoding failed or its allocation exceeds the configured bound")]
    InvalidImage,
    #[error("assembled PDF exceeds the configured size bound")]
    TooLarge,
    #[error("PDF serialization failed")]
    Serialize,
    #[error("PDF page selection is invalid")]
    InvalidSelection,
}

/// Materializes a bounded, ordered subset of an already-inspected PDF. The
/// returned document is self-contained and its pages are renumbered from one.
pub fn select_pdf_pages(source: &[u8], selected: &[usize]) -> Result<Vec<u8>, PdfAssemblyError> {
    let mut document = Document::load_mem_with_options(
        source,
        lopdf::LoadOptions::with_max_decompressed_size(MAX_PDF_BYTES),
    )
    .map_err(|_| PdfAssemblyError::InvalidSelection)?;
    if document.is_encrypted() || selected.is_empty() || selected.windows(2).any(|p| p[0] >= p[1]) {
        return Err(PdfAssemblyError::InvalidSelection);
    }
    let page_count = document.get_pages().len();
    if selected.last().is_some_and(|page| *page > page_count) {
        return Err(PdfAssemblyError::InvalidSelection);
    }
    let selected = selected
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    let removed = (1..=page_count)
        .filter(|page| !selected.contains(page))
        .map(u32::try_from)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| PdfAssemblyError::InvalidSelection)?;
    document.delete_pages(&removed);
    document.prune_objects();
    document.renumber_objects();
    let mut output = Vec::new();
    document
        .save_to(&mut output)
        .map_err(|_| PdfAssemblyError::Serialize)?;
    if output.len() > MAX_PDF_BYTES {
        return Err(PdfAssemblyError::TooLarge);
    }
    Ok(output)
}

/// Builds a deterministic PDF whose pages have the same pixel dimensions and
/// orientation as the supplied images. Image bytes are decoded before any
/// allocation proportional to the decoded content is retained.
pub fn images_to_pdf(images: &[&[u8]]) -> Result<Vec<u8>, PdfAssemblyError> {
    if images.is_empty() {
        return Err(PdfAssemblyError::Empty);
    }
    let mut document = Document::with_version("1.7");
    let pages_id = document.new_object_id();
    let mut page_ids = Vec::with_capacity(images.len());

    for (ordinal, source) in images.iter().enumerate() {
        let reader = image::ImageReader::new(std::io::Cursor::new(*source))
            .with_guessed_format()
            .map_err(|_| PdfAssemblyError::InvalidImage)?;
        let image = reader
            .decode()
            .map_err(|_| PdfAssemblyError::InvalidImage)?;
        let (width, height) = (image.width(), image.height());
        let pixels = u64::from(width)
            .checked_mul(u64::from(height))
            .ok_or(PdfAssemblyError::InvalidImage)?;
        if width == 0
            || height == 0
            || width > MAX_DIMENSION
            || height > MAX_DIMENSION
            || pixels > MAX_PIXELS
        {
            return Err(PdfAssemblyError::InvalidImage);
        }
        let rgb = image.into_rgb8().into_raw();
        let mut image_stream = Stream::new(
            dictionary! {
                "Type" => "XObject",
                "Subtype" => "Image",
                "Width" => i64::from(width),
                "Height" => i64::from(height),
                "ColorSpace" => "DeviceRGB",
                "BitsPerComponent" => 8,
            },
            rgb,
        );
        image_stream
            .compress()
            .map_err(|_| PdfAssemblyError::Serialize)?;
        let image_id = document.add_object(image_stream);
        let image_name = format!("Im{}", ordinal + 1);
        let content = format!("q {} 0 0 {} 0 0 cm /{} Do Q", width, height, image_name);
        let content_id = document.add_object(Stream::new(dictionary! {}, content.into_bytes()));
        let resources = dictionary! {
            "XObject" => dictionary! { image_name.as_bytes() => image_id },
        };
        let page_id = document.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), i64::from(width).into(), i64::from(height).into()],
            "Resources" => resources,
            "Contents" => content_id,
        });
        page_ids.push(page_id);
    }

    document.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => page_ids.iter().copied().map(Object::Reference).collect::<Vec<_>>(),
            "Count" => page_ids.len() as i64,
        }),
    );
    let catalog_id = document.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    document.trailer.set("Root", catalog_id);
    let mut output = Vec::new();
    document
        .save_to(&mut output)
        .map_err(|_| PdfAssemblyError::Serialize)?;
    if output.len() > MAX_PDF_BYTES {
        return Err(PdfAssemblyError::TooLarge);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_input() {
        assert!(matches!(images_to_pdf(&[]), Err(PdfAssemblyError::Empty)));
    }

    #[test]
    fn assembles_mixed_image_pages_with_deterministic_coverage() {
        let first = image_bytes(image::ImageFormat::Png, [255, 0, 0]);
        let second = image_bytes(image::ImageFormat::Jpeg, [0, 0, 255]);

        let pdf = images_to_pdf(&[&first, &second]).unwrap();
        let document = lopdf::Document::load_mem(&pdf).unwrap();

        assert_eq!(document.get_pages().len(), 2);
    }

    #[test]
    fn materializes_selected_pdf_pages_in_source_order() {
        let first = image_bytes(image::ImageFormat::Png, [255, 0, 0]);
        let second = image_bytes(image::ImageFormat::Png, [0, 255, 0]);
        let third = image_bytes(image::ImageFormat::Png, [0, 0, 255]);
        let source = images_to_pdf(&[&first, &second, &third]).unwrap();

        let selected = select_pdf_pages(&source, &[2, 3]).unwrap();
        assert_eq!(
            lopdf::Document::load_mem(&selected)
                .unwrap()
                .get_pages()
                .len(),
            2
        );
        assert!(matches!(
            select_pdf_pages(&source, &[3, 2]),
            Err(PdfAssemblyError::InvalidSelection)
        ));
    }

    fn image_bytes(format: image::ImageFormat, color: [u8; 3]) -> Vec<u8> {
        let image = image::RgbImage::from_pixel(2, 3, image::Rgb(color));
        let mut output = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgb8(image)
            .write_to(&mut output, format)
            .unwrap();
        output.into_inner()
    }
}
