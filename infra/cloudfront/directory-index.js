// CloudFront Function (viewer-request) to resolve directory URLs to index.html
// when serving a private S3 bucket via Origin Access Control (OAC).
function handler(event) {
  var request = event.request;
  var uri = request.uri;

  if (uri.endsWith('/')) {
    request.uri += 'index.html';
  } else if (!uri.includes('.')) {
    request.uri += '/index.html';
  }

  return request;
}
