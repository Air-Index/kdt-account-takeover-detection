data "aws_caller_identity" "current" {}

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "mgmt" {
  name               = "kdt-mgmt-role"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

# responder.py가 실제로 호출하는 API 3개만 허용
data "aws_iam_policy_document" "nacl_responder" {
  statement {
    sid       = "DescribeNacl"
    actions   = ["ec2:DescribeNetworkAcls"]
    resources = ["*"] # Describe 계열은 리소스 지정이 안 됨
  }
  statement {
    sid     = "EditWebNaclOnly"
    actions = ["ec2:CreateNetworkAclEntry", "ec2:DeleteNetworkAclEntry"]
    resources = [
      "arn:aws:ec2:${var.region}:${data.aws_caller_identity.current.account_id}:network-acl/${aws_network_acl.web.id}"
    ]
  }
}

resource "aws_iam_role_policy" "mgmt_nacl" {
  name   = "kdt-nacl-responder"
  role   = aws_iam_role.mgmt.id
  policy = data.aws_iam_policy_document.nacl_responder.json
}

resource "aws_iam_instance_profile" "mgmt" {
  name = "kdt-mgmt-profile"
  role = aws_iam_role.mgmt.name
}
