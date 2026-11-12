pub enum HttpMethod {
	GET,
	POST,
	PUT,
	PATCH,
	DELETE,
}

pub struct HttpRequest {
	url: String,
	method: HttpMethod,
	body: Vec<u8>,
}

pub struct HttpResponse {
	status: u16,
	headers: Vec<(String, String)>,
	body: Vec<u8>,
}

#[allow(async_fn_in_trait)]
pub trait HttpClient {
	async fn request(&self, req: HttpRequest) -> HttpResponse;
}
