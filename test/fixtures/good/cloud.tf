resource "aws_security_group" "web" {
  ingress {
    from_port = 22
    to_port = 22
    cidr_blocks = ["10.0.0.0/8"]
  }
  ingress {
    from_port = 443
    to_port = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_s3_bucket_acl" "logs" {
  acl = "private"
}
resource "aws_iam_policy" "limited" {
  policy = jsonencode({ Statement = [
    { Effect = "Deny", Action = "*", Resource = "*" },
    { Effect = "Allow", Action = "iam:PassRole", Resource = "arn:aws:iam::123456789012:role/task" }
  ] })
}
