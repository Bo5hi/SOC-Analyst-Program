SOC_TOOLS.registerData('cloud', 'w15-capstone', {
 "title": "Capstone: anovak access keys and the portal uploads bucket (INC-2027-0419-01)",
 "account": "111122223333",
 "alias": "kestrel-prod",
 "homeRegion": "us-east-2",
 "now": "2027-04-19T15:00:00Z",
 "end": "2027-04-19T22:00:00Z",
 "responder": {
  "role": "kestrel-soc-responder",
  "roleId": "AROA4KSTSOC7RESP2QWE",
  "session": "adm_soc",
  "key": "ASIA4KSTX9SOCR7Q2LMB",
  "ip": "203.0.113.5"
 },
 "trailNote": "Loaded: 15 to 19 April 2027, management events and S3 data events for kestrel-portal-uploads.",
 "briefing": [
  "Monday 19 April 2027, 15:00 UTC. Day 3 of the capstone. GuardDuty raised findings on Sunday morning (KST-15104) for the IAM user anovak, an engineer on leave since Friday. His long-term access key is stored for the AWS CLI on his engineering workstation, KST-ENG-WS-012.",
  "kestrel-portal-uploads holds files customers upload to the portal with their requests for quotation: drawings, specifications and pricing. Some are under NDA.",
  "Work out what the attacker did with the account, then cut off every credential they hold. Responder actions are written to CloudTrail as kestrel-soc-responder and cost one minute each."
 ],
 "alerts": [
  {
   "t": "2027-04-18T08:25:13Z",
   "source": "GuardDuty us-east-1",
   "text": "Persistence:IAMUser/AnomalousBehavior on IAM user anovak (severity 5.0). Not acknowledged."
  },
  {
   "t": "2027-04-18T08:25:13Z",
   "source": "GuardDuty us-east-1",
   "text": "Discovery:IAMUser/AnomalousBehavior on IAM user anovak (severity 2.0). Not acknowledged."
  }
 ],
 "regions": [
  [
   "us-east-1",
   "N. Virginia"
  ],
  [
   "us-east-2",
   "Ohio"
  ],
  [
   "us-west-2",
   "Oregon"
  ]
 ],
 "iam": {
  "users": [
   {
    "name": "anovak",
    "id": "AIDA4KSTJX2PLM7QW3EVN",
    "created": "2024-08-19T15:02:44Z",
    "groups": [
     "kestrel-developers"
    ],
    "policies": [
     "arn:aws:iam::111122223333:policy/kestrel-self-manage-keys"
    ],
    "inline": [],
    "console": null,
    "mfa": [],
    "keys": [
     {
      "id": "AKIA4KSTQ6WENG7V2XRT",
      "status": "Active",
      "created": "2027-03-05T15:12:40Z"
     },
     {
      "id": "AKIA4KSTR5ZB3MXH7QWE",
      "status": "Active",
      "created": "2027-04-18T08:09:40Z"
     }
    ],
    "tags": {
     "Team": "Portal",
     "Owner": "anovak@kestrelmfg.example"
    }
   },
   {
    "name": "svc_portal_ci",
    "id": "AIDA4KSTCI7PORTAL2Q8M",
    "created": "2027-03-04T19:40:00Z",
    "groups": [],
    "policies": [
     "arn:aws:iam::111122223333:policy/kestrel-portal-deploy"
    ],
    "inline": [],
    "console": null,
    "mfa": [],
    "keys": [
     {
      "id": "AKIA4KSTCI3RELW5ZQ7N",
      "status": "Active",
      "created": "2027-03-04T19:41:10Z"
     }
    ],
    "tags": {
     "Team": "Portal",
     "Purpose": "CI deploys (rotated after the March incident)"
    }
   },
   {
    "name": "adm_jsmith",
    "id": "AIDA4KSTJS9ADM4RTY6P",
    "created": "2023-05-02T14:00:00Z",
    "groups": [
     "kestrel-admins"
    ],
    "policies": [],
    "inline": [],
    "console": {
     "created": "2023-05-02T14:00:00Z"
    },
    "mfa": [
     {
      "serial": "arn:aws:iam::111122223333:mfa/adm_jsmith",
      "at": "2023-05-02"
     }
    ],
    "keys": [],
    "tags": {
     "Team": "IT"
    }
   },
   {
    "name": "rhughes",
    "id": "AIDA4KSTRH5DEV2QX8PL",
    "created": "2025-02-11T16:20:00Z",
    "groups": [
     "kestrel-developers"
    ],
    "policies": [],
    "inline": [],
    "console": {
     "created": "2025-02-11T16:20:00Z"
    },
    "mfa": [
     {
      "serial": "arn:aws:iam::111122223333:mfa/rhughes",
      "at": "2025-02-11"
     }
    ],
    "keys": [],
    "tags": {
     "Team": "Portal"
    }
   }
  ],
  "groups": [
   {
    "name": "kestrel-developers",
    "policies": [
     "arn:aws:iam::111122223333:policy/kestrel-portal-dev"
    ],
    "created": "2024-08-19"
   },
   {
    "name": "kestrel-admins",
    "policies": [
     "arn:aws:iam::aws:policy/AdministratorAccess"
    ],
    "created": "2023-05-02"
   }
  ],
  "roles": [
   {
    "name": "kestrel-soc-responder",
    "id": "AROA4KSTSOC7RESP2QWE",
    "created": "2026-12-07",
    "description": "SOC incident response role, MFA required to assume.",
    "trusted": "Account 111122223333 with MFA",
    "trust": {
     "Version": "2012-10-17",
     "Statement": [
      {
       "Effect": "Allow",
       "Principal": {
        "AWS": "arn:aws:iam::111122223333:root"
       },
       "Action": "sts:AssumeRole",
       "Condition": {
        "Bool": {
         "aws:MultiFactorAuthPresent": "true"
        }
       }
      }
     ]
    },
    "policies": [
     "arn:aws:iam::aws:policy/AdministratorAccess"
    ]
   },
   {
    "name": "kestrel-portal-app-role",
    "id": "AROA4KSTPORTALAPP7Q2W",
    "created": "2024-08-20",
    "description": "Instance role for the customer portal web servers.",
    "trusted": "ec2.amazonaws.com",
    "trust": {
     "Version": "2012-10-17",
     "Statement": [
      {
       "Effect": "Allow",
       "Principal": {
        "Service": "ec2.amazonaws.com"
       },
       "Action": "sts:AssumeRole"
      }
     ]
    },
    "policies": [
     "arn:aws:iam::111122223333:policy/kestrel-portal-dev"
    ]
   }
  ],
  "policies": [
   {
    "arn": "arn:aws:iam::111122223333:policy/kestrel-portal-dev",
    "name": "kestrel-portal-dev",
    "type": "Customer managed",
    "version": "v4",
    "created": "2024-08-19",
    "description": "Developer and application access to the portal buckets.",
    "doc": {
     "Version": "2012-10-17",
     "Statement": [
      {
       "Sid": "PortalBuckets",
       "Effect": "Allow",
       "Action": [
        "s3:ListBucket",
        "s3:GetObject",
        "s3:PutObject"
       ],
       "Resource": [
        "arn:aws:s3:::kestrel-portal-uploads",
        "arn:aws:s3:::kestrel-portal-uploads/*",
        "arn:aws:s3:::kestrel-portal-releases",
        "arn:aws:s3:::kestrel-portal-releases/*"
       ]
      },
      {
       "Sid": "ListAll",
       "Effect": "Allow",
       "Action": [
        "s3:ListAllMyBuckets"
       ],
       "Resource": "*"
      }
     ]
    }
   },
   {
    "arn": "arn:aws:iam::111122223333:policy/kestrel-self-manage-keys",
    "name": "kestrel-self-manage-keys",
    "type": "Customer managed",
    "version": "v2",
    "created": "2024-08-19",
    "description": "Lets a user read their own IAM details and manage their own access keys.",
    "doc": {
     "Version": "2012-10-17",
     "Statement": [
      {
       "Sid": "OwnKeysAndDetails",
       "Effect": "Allow",
       "Action": [
        "iam:GetUser",
        "iam:ListAccessKeys",
        "iam:CreateAccessKey",
        "iam:UpdateAccessKey",
        "iam:DeleteAccessKey",
        "iam:ListAttachedUserPolicies",
        "iam:ListGroupsForUser"
       ],
       "Resource": "arn:aws:iam::*:user/${aws:username}"
      }
     ]
    }
   },
   {
    "arn": "arn:aws:iam::111122223333:policy/kestrel-portal-deploy",
    "name": "kestrel-portal-deploy",
    "type": "Customer managed",
    "version": "v1",
    "created": "2027-03-04",
    "description": "CI pipeline: describe and deploy to the portal instances.",
    "doc": {
     "Version": "2012-10-17",
     "Statement": [
      {
       "Effect": "Allow",
       "Action": [
        "ec2:DescribeInstances",
        "s3:PutObject"
       ],
       "Resource": "*"
      }
     ]
    }
   }
  ]
 },
 "s3": [
  {
   "name": "kestrel-portal-uploads",
   "region": "us-east-2",
   "created": "2024-08-20",
   "encryption": "SSE-KMS",
   "versioning": "Enabled",
   "objects": "18,442",
   "purpose": "Customer RFQ uploads from the portal (drawings, specifications, pricing)",
   "pab": {
    "BlockPublicAcls": true,
    "IgnorePublicAcls": true,
    "BlockPublicPolicy": true,
    "RestrictPublicBuckets": true
   },
   "policy": {
    "Version": "2012-10-17",
    "Statement": [
     {
      "Sid": "DenyInsecureTransport",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
       "arn:aws:s3:::kestrel-portal-uploads",
       "arn:aws:s3:::kestrel-portal-uploads/*"
      ],
      "Condition": {
       "Bool": {
        "aws:SecureTransport": "false"
       }
      }
     }
    ]
   }
  },
  {
   "name": "kestrel-portal-releases",
   "region": "us-east-2",
   "created": "2024-08-20",
   "encryption": "SSE-S3",
   "versioning": "Enabled",
   "objects": "312",
   "purpose": "Portal build artifacts",
   "pab": {
    "BlockPublicAcls": true,
    "IgnorePublicAcls": true,
    "BlockPublicPolicy": true,
    "RestrictPublicBuckets": true
   },
   "policy": null
  },
  {
   "name": "kestrel-cloudtrail-111122223333",
   "region": "us-east-2",
   "created": "2023-05-02",
   "encryption": "SSE-KMS",
   "versioning": "Enabled",
   "objects": "412,903",
   "purpose": "CloudTrail log archive",
   "pab": {
    "BlockPublicAcls": true,
    "IgnorePublicAcls": true,
    "BlockPublicPolicy": true,
    "RestrictPublicBuckets": true
   },
   "policy": null
  }
 ],
 "ec2": [
  {
   "id": "i-0a1b2c3d4e5f60718",
   "name": "kestrel-portal-web-1",
   "region": "us-east-2",
   "az": "us-east-2a",
   "type": "t3.large",
   "state": "running",
   "launched": "2026-11-03T16:20:11Z",
   "launchedBy": "arn:aws:iam::111122223333:user/svc_portal_ci",
   "image": "ami-0f8e3b2a6c1d4e597",
   "keyName": "kestrel-ops-2026",
   "privateIp": "10.100.12.41",
   "publicIp": "",
   "sg": "sg-04d2c6b1a9e7f3058",
   "termProtection": true,
   "profile": "kestrel-portal-app-role",
   "tags": {
    "Name": "kestrel-portal-web-1"
   },
   "attacker": false
  }
 ],
 "trails": [
  {
   "name": "kestrel-mgmt-trail",
   "region": "us-east-2",
   "multiRegion": true,
   "org": false,
   "bucket": "kestrel-cloudtrail-111122223333",
   "dataEvents": [
    "S3: kestrel-portal-uploads"
   ],
   "logging": true
  }
 ],
 "guardduty": {
  "regions": [
   "us-east-1",
   "us-east-2"
  ],
  "findings": [
   {
    "id": "6bdb8f541986495b503e69e0c07bcb10",
    "type": "Persistence:IAMUser/AnomalousBehavior",
    "severity": 5,
    "region": "us-east-1",
    "accountId": "111122223333",
    "createdAt": "2027-04-18T08:25:13Z",
    "updatedAt": "2027-04-18T08:09:40Z",
    "title": "User anovak called an API commonly used to keep access, in an unusual way.",
    "description": "APIs commonly used for persistence, such as CreateAccessKey, were called by IAM user anovak from a remote IP address the account has not used before.",
    "resource": {
     "resourceType": "AccessKey",
     "accessKeyDetails": {
      "userName": "anovak",
      "userType": "IAMUser",
      "principalId": "AIDA4KSTJX2PLM7QW3EVN",
      "accessKeyId": "AKIA4KSTQ6WENG7V2XRT"
     }
    },
    "service": {
     "action": {
      "actionType": "AWS_API_CALL",
      "awsApiCallAction": {
       "api": "CreateAccessKey",
       "serviceName": "iam.amazonaws.com",
       "callerType": "Remote IP",
       "remoteIpDetails": {
        "ipAddressV4": "192.0.2.147",
        "country": {
         "countryName": "Germany"
        },
        "organization": {
         "asnOrg": "Example Hosting GmbH (documentation range)"
        }
       }
      }
     },
     "count": 1,
     "eventFirstSeen": "2027-04-18T08:09:40Z",
     "eventLastSeen": "2027-04-18T08:09:40Z"
    }
   },
   {
    "id": "b771c910ec15a6a8e0bf98a50a7ca5c5",
    "type": "Discovery:IAMUser/AnomalousBehavior",
    "severity": 2,
    "region": "us-east-1",
    "accountId": "111122223333",
    "createdAt": "2027-04-18T08:25:13Z",
    "updatedAt": "2027-04-18T08:07:30Z",
    "title": "User anovak called discovery APIs in an unusual way.",
    "description": "APIs commonly used to discover permissions and resources were called by IAM user anovak from a remote IP address the account has not used before.",
    "resource": {
     "resourceType": "AccessKey",
     "accessKeyDetails": {
      "userName": "anovak",
      "userType": "IAMUser",
      "principalId": "AIDA4KSTJX2PLM7QW3EVN",
      "accessKeyId": "AKIA4KSTQ6WENG7V2XRT"
     }
    },
    "service": {
     "action": {
      "actionType": "AWS_API_CALL",
      "awsApiCallAction": {
       "api": "ListAttachedUserPolicies",
       "serviceName": "iam.amazonaws.com",
       "callerType": "Remote IP",
       "remoteIpDetails": {
        "ipAddressV4": "192.0.2.147",
        "country": {
         "countryName": "Germany"
        },
        "organization": {
         "asnOrg": "Example Hosting GmbH (documentation range)"
        }
       }
      }
     },
     "count": 4,
     "eventFirstSeen": "2027-04-18T08:05:40Z",
     "eventLastSeen": "2027-04-18T08:07:30Z"
    }
   }
  ]
 },
 "attacker": {
  "schedule": [
   {
    "kind": "api",
    "times": [
     "2027-04-19T15:14:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0453-riverbend-muni-pump-housing.step",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/03/RFQ-27-0435-tristate-mining-volute-casting.pdf",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T15:44:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/03/RFQ-27-0436-heartland-dairy-discharge-flange.pdf",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/03/RFQ-27-0320-cedar-falls-paper-discharge-flange.step",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T16:14:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0432-riverbend-muni-baseplate.dwg",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0471-gulfline-chem-impeller-rev-c.pdf",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T16:44:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0387-riverbend-muni-motor-adapter.pdf",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/03/RFQ-27-0438-cedar-falls-paper-volute-casting.step",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T17:14:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0318-gulfline-chem-bearing-frame.pdf",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0306-tristate-mining-baseplate.dwg",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T17:44:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/03/RFQ-27-0348-gulfline-chem-impeller-rev-c.dwg",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0314-bluestem-energy-motor-adapter.pdf",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T18:14:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0301-cedar-falls-paper-impeller-rev-c.pdf",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/03/RFQ-27-0431-bluestem-energy-impeller-rev-c.dwg",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T18:44:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/03/RFQ-27-0424-ozark-agri-pump-housing.pdf",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/03/RFQ-27-0310-ozark-agri-volute-casting.step",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T19:14:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/03/RFQ-27-0355-heartland-dairy-wear-ring.pdf",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0459-riverbend-muni-baseplate.pdf",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T19:44:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0427-gulfline-chem-bearing-frame.step",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0439-cedar-falls-paper-baseplate.step",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T20:14:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/03/RFQ-27-0435-riverbend-muni-discharge-flange.pdf",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0422-gulfline-chem-bearing-frame.step",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T20:44:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/03/RFQ-27-0332-cedar-falls-paper-pump-housing.pdf",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0394-bluestem-energy-wear-ring.dwg",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T21:14:00Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTR5ZB3MXH7QWE",
     "AKIA4KSTQ6WENG7V2XRT"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "s3",
      "n": "ListObjects",
      "bucket": "kestrel-portal-uploads",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/03/RFQ-27-0454-heartland-dairy-shaft-assembly.pdf",
      "data": true
     },
     {
      "s": "s3",
      "n": "GetObject",
      "bucket": "kestrel-portal-uploads",
      "key": "rfq/2027/04/RFQ-27-0444-ozark-agri-wear-ring.dwg",
      "data": true
     }
    ]
   },
   {
    "kind": "api",
    "times": [
     "2027-04-19T16:05:20Z",
     "2027-04-19T18:35:20Z"
    ],
    "ip": "203.0.113.112",
    "ua": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
    "creds": [
     "AKIA4KSTQ6WENG7V2XRT",
     "AKIA4KSTR5ZB3MXH7QWE"
    ],
    "useNewCreds": true,
    "steps": [
     {
      "s": "sts",
      "n": "GetCallerIdentity"
     },
     {
      "s": "iam",
      "n": "CreateAccessKey",
      "user": "anovak"
     }
    ]
   }
  ]
 },
 "records": [
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T13:00:00Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0300-riverbend-muni-seal-kit.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 8797754,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "002445aaf15622ca6ea3cb7e",
    "bytesTransferredOut": 0
   },
   "requestID": "4AE4DBE9D1092B44",
   "eventID": "41438dba-8675-466a-96bb-58e1012f7dac",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0300-riverbend-muni-seal-kit.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJS9ADM4RTY6P",
    "arn": "arn:aws:iam::111122223333:user/adm_jsmith",
    "accountId": "111122223333",
    "userName": "adm_jsmith"
   },
   "eventTime": "2027-04-15T14:02:11Z",
   "eventSource": "signin.amazonaws.com",
   "eventName": "ConsoleLogin",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "203.0.113.5",
   "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 Edg/123.0.0.0",
   "requestParameters": null,
   "responseElements": {
    "ConsoleLogin": "Success"
   },
   "additionalEventData": {
    "LoginTo": "https://console.aws.amazon.com/console/home",
    "MobileVersion": "No",
    "MFAUsed": "Yes"
   },
   "requestID": "ABBD5B9CE78EA65B",
   "eventID": "e9ce28af-e1e5-439a-9f36-c8ed088a5d57",
   "readOnly": false,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management"
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T14:12:43Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0358-gulfline-chem-bearing-frame.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 1689793,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "b445946aa3a41ac605c8695a",
    "bytesTransferredOut": 0
   },
   "requestID": "1253B4A531109B39",
   "eventID": "19640960-4170-4dbd-a644-40feb0b2d39e",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0358-gulfline-chem-bearing-frame.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTCI7PORTAL2Q8M",
    "arn": "arn:aws:iam::111122223333:user/svc_portal_ci",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTCI3RELW5ZQ7N",
    "userName": "svc_portal_ci"
   },
   "eventTime": "2027-04-15T14:31:02Z",
   "eventSource": "sts.amazonaws.com",
   "eventName": "GetCallerIdentity",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "203.0.113.5",
   "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/5.15 exe/x86_64.ubuntu.22 prompt/off",
   "requestParameters": null,
   "responseElements": null,
   "requestID": "7010EB863E20AE0D",
   "eventID": "6ed53141-2506-4803-8c95-d09def9fa5ba",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sts.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTCI7PORTAL2Q8M",
    "arn": "arn:aws:iam::111122223333:user/svc_portal_ci",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTCI3RELW5ZQ7N",
    "userName": "svc_portal_ci"
   },
   "eventTime": "2027-04-15T14:31:24Z",
   "eventSource": "ec2.amazonaws.com",
   "eventName": "DescribeInstances",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.5",
   "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/5.15 exe/x86_64.ubuntu.22 prompt/off",
   "requestParameters": {
    "instancesSet": {},
    "filterSet": {
     "items": [
      {
       "name": "tag:Name",
       "valueSet": {
        "items": [
         {
          "value": "kestrel-portal-web-*"
         }
        ]
       }
      }
     ]
    }
   },
   "responseElements": null,
   "requestID": "540EE0085DD7F72D",
   "eventID": "8abddbc3-69ff-4463-8c20-ba96d391a076",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ec2.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T14:50:13Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0411-prairie-water-wear-ring.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 3130330,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "7ac5380931a57b4fdb5497a4",
    "bytesTransferredOut": 0
   },
   "requestID": "8D7325F9F1ED5022",
   "eventID": "b3d7ef1a-dfc5-4d20-b805-b6c16167cdd8",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0411-prairie-water-wear-ring.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T14:50:51Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0358-gulfline-chem-bearing-frame.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "644d4c804eab42c03eb7a368",
    "bytesTransferredOut": 8624140
   },
   "requestID": "D4C3561667D18DA6",
   "eventID": "8082cc98-1f0c-4dba-bb53-db73ee719002",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0358-gulfline-chem-bearing-frame.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T15:07:02Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0411-prairie-water-wear-ring.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "9b35156c1549e199210e610b",
    "bytesTransferredOut": 5328449
   },
   "requestID": "4E324CE2BFCF8A21",
   "eventID": "ef23baea-ebca-47b5-8a94-46bdcb1a398f",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0411-prairie-water-wear-ring.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T15:15:15Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0410-bluestem-energy-motor-adapter.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 5991240,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "a299dc05646a5ebf58ddd941",
    "bytesTransferredOut": 0
   },
   "requestID": "3D5BEF330ACF0D2F",
   "eventID": "8393608d-618d-4868-a7c4-e8bdf5af1e9f",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0410-bluestem-energy-motor-adapter.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T16:15:20Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0392-bluestem-energy-volute-casting.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 3501078,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "6520938ffc354d854b5c819d",
    "bytesTransferredOut": 0
   },
   "requestID": "659E9A0F53804D7A",
   "eventID": "3eec308d-20b3-4b91-8a16-4ac0816a384a",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0392-bluestem-energy-volute-casting.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T17:03:53Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0392-bluestem-energy-volute-casting.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "9691c05d916e2e3b8f7a1cd3",
    "bytesTransferredOut": 4289710
   },
   "requestID": "2A8BE7A3EBA78489",
   "eventID": "30fe0953-77f1-4c96-b49e-427723a9b9b1",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0392-bluestem-energy-volute-casting.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T17:16:20Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0308-cedar-falls-paper-impeller-rev-c.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 5765335,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "41de443a8bca418d4db59330",
    "bytesTransferredOut": 0
   },
   "requestID": "26358FCC1E1D20A8",
   "eventID": "6faa09e9-7076-4490-867a-031858773a33",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0308-cedar-falls-paper-impeller-rev-c.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T17:56:55Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0308-cedar-falls-paper-impeller-rev-c.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "a0920dbdaf25094d9ac269f6",
    "bytesTransferredOut": 7856799
   },
   "requestID": "BF2CA48AF880DD25",
   "eventID": "a73df2c0-662e-4ec1-bdbd-01e22eb6d1ea",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0308-cedar-falls-paper-impeller-rev-c.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T17:59:18Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0432-bluestem-energy-wear-ring.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 2317294,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "ac709efec30f81014acbf8b0",
    "bytesTransferredOut": 0
   },
   "requestID": "B825A2C27118B2FE",
   "eventID": "a12a01b6-fb61-4b16-b822-aeb0b5401910",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0432-bluestem-energy-wear-ring.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T18:39:29Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0432-bluestem-energy-wear-ring.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "0ae7b60aab632e69eebf5493",
    "bytesTransferredOut": 6174477
   },
   "requestID": "FA2DE691B7FE28F7",
   "eventID": "8ab46dbc-334d-4999-9dc4-04c501fd25c2",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0432-bluestem-energy-wear-ring.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T18:59:08Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0455-heartland-dairy-seal-kit.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 1430587,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "8200613c98250e24ca55360b",
    "bytesTransferredOut": 0
   },
   "requestID": "68EECE2A90635517",
   "eventID": "fc4524f0-ba46-4bd5-a31e-9148afe68b76",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0455-heartland-dairy-seal-kit.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T19:45:01Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0455-heartland-dairy-seal-kit.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "df78a477d1d30cd8a927f0f9",
    "bytesTransferredOut": 2081879
   },
   "requestID": "D4C320D31D249BDC",
   "eventID": "c4138ad6-d2ce-49b8-be9a-9f22a8e1a0b4",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0455-heartland-dairy-seal-kit.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T20:09:08Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0467-gulfline-chem-seal-kit.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 7935258,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "2297746cef37ef768e39b881",
    "bytesTransferredOut": 0
   },
   "requestID": "455929439EE78D7C",
   "eventID": "61dae1d1-df7f-4ab6-a374-739d8c53407e",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0467-gulfline-chem-seal-kit.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T20:45:40Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0334-cedar-falls-paper-pump-housing.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 841819,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "349e5d650552bfc94319ffa4",
    "bytesTransferredOut": 0
   },
   "requestID": "D6CF214F9FDFA09E",
   "eventID": "1bfe73bc-0e94-4bc0-bdcf-07c56d9d760e",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0334-cedar-falls-paper-pump-housing.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T22:14:33Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0464-riverbend-muni-pump-housing.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 7581415,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "32c681dd4cb8dbe5037f26f3",
    "bytesTransferredOut": 0
   },
   "requestID": "8C75FF4571D4F9BC",
   "eventID": "418970cf-5c07-4fae-af69-5a0ad2fde05b",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0464-riverbend-muni-pump-housing.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T22:46:35Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0367-riverbend-muni-shaft-assembly.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 4780317,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "9fb2104dfa192d2f63f73dc7",
    "bytesTransferredOut": 0
   },
   "requestID": "64E9CAF216AEEF3F",
   "eventID": "48146d1e-6160-43d6-a0c3-05062063d016",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0367-riverbend-muni-shaft-assembly.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-15T23:27:31Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0356-ozark-agri-motor-adapter.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 8603957,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "c2c820030dcfb246549274f9",
    "bytesTransferredOut": 0
   },
   "requestID": "2769786721B6EE30",
   "eventID": "361954f8-226b-4105-a16e-ea2f6afb9a83",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0356-ozark-agri-motor-adapter.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T01:41:40Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0321-gulfline-chem-wear-ring.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 5106044,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "4300c25db4d03aea29e6d2b0",
    "bytesTransferredOut": 0
   },
   "requestID": "1D209BFEB3BC8B16",
   "eventID": "1e91a63c-3e02-487d-bdaf-dd6c35bf67e5",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0321-gulfline-chem-wear-ring.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T08:28:13Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0386-ozark-agri-baseplate.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 308833,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "7a319ca88c4a93a900d5caed",
    "bytesTransferredOut": 0
   },
   "requestID": "A83DC8F8E9FE9275",
   "eventID": "e4e2d94b-59b3-44ed-939c-a717049657d2",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0386-ozark-agri-baseplate.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T08:58:27Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0483-ozark-agri-discharge-flange.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 3276900,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "fcf399419d6a142032f77558",
    "bytesTransferredOut": 0
   },
   "requestID": "E19D832E5BC098C2",
   "eventID": "a3c129d3-cb15-4e0a-862e-4e2aeaef2a08",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0483-ozark-agri-discharge-flange.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T09:06:09Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0386-ozark-agri-baseplate.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "3d7e0fe0a204f77c30bc30c3",
    "bytesTransferredOut": 8688453
   },
   "requestID": "DCE317E37AF4CF3C",
   "eventID": "8c3a911b-f334-4658-b396-333774831dce",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0386-ozark-agri-baseplate.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T09:09:48Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0483-ozark-agri-discharge-flange.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "b576b6b90e589c70a1eeafd6",
    "bytesTransferredOut": 2695512
   },
   "requestID": "218F2ABA713BC657",
   "eventID": "ada5878d-c4f3-44dd-b5a9-ae26d2de7511",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0483-ozark-agri-discharge-flange.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T13:00:46Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0372-gulfline-chem-discharge-flange.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 7665009,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "4ab48bbf0ed7384b21cc2e9b",
    "bytesTransferredOut": 0
   },
   "requestID": "641FC882F5097716",
   "eventID": "f6982ab3-fd7f-4723-b0ea-98cdd7320b86",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0372-gulfline-chem-discharge-flange.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T14:29:37Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0364-gulfline-chem-discharge-flange.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 8711059,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "5381420c72f85aad40e0b5e7",
    "bytesTransferredOut": 0
   },
   "requestID": "9FFFE31B1DA0A0D5",
   "eventID": "52c6fae7-6681-474d-a964-3ac996dde198",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0364-gulfline-chem-discharge-flange.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTCI7PORTAL2Q8M",
    "arn": "arn:aws:iam::111122223333:user/svc_portal_ci",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTCI3RELW5ZQ7N",
    "userName": "svc_portal_ci"
   },
   "eventTime": "2027-04-16T14:31:02Z",
   "eventSource": "sts.amazonaws.com",
   "eventName": "GetCallerIdentity",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "203.0.113.5",
   "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/5.15 exe/x86_64.ubuntu.22 prompt/off",
   "requestParameters": null,
   "responseElements": null,
   "requestID": "A6E48BC1991BEA7C",
   "eventID": "2a9c2f93-9176-47ad-8c25-ae73f6a48fb2",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sts.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTCI7PORTAL2Q8M",
    "arn": "arn:aws:iam::111122223333:user/svc_portal_ci",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTCI3RELW5ZQ7N",
    "userName": "svc_portal_ci"
   },
   "eventTime": "2027-04-16T14:31:24Z",
   "eventSource": "ec2.amazonaws.com",
   "eventName": "DescribeInstances",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.5",
   "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/5.15 exe/x86_64.ubuntu.22 prompt/off",
   "requestParameters": {
    "instancesSet": {},
    "filterSet": {
     "items": [
      {
       "name": "tag:Name",
       "valueSet": {
        "items": [
         {
          "value": "kestrel-portal-web-*"
         }
        ]
       }
      }
     ]
    }
   },
   "responseElements": null,
   "requestID": "0F0D96CF64693F4B",
   "eventID": "1e93005d-af5f-4c75-b857-52cc9edb0274",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ec2.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T15:12:26Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0364-gulfline-chem-discharge-flange.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "1e42c257a6f6f973469af536",
    "bytesTransferredOut": 1015043
   },
   "requestID": "DF9C1B16B68BA9C8",
   "eventID": "c9fd0229-8615-492f-98ac-8e91d26617da",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0364-gulfline-chem-discharge-flange.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T15:42:36Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0443-prairie-water-shaft-assembly.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 7242547,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "3f1e2b39e9fc466996c3945b",
    "bytesTransferredOut": 0
   },
   "requestID": "D3C09E7267CDEE01",
   "eventID": "6f8236d3-3e7d-48e2-a789-bcb202e86547",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0443-prairie-water-shaft-assembly.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T16:32:04Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0443-prairie-water-shaft-assembly.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "559a07ffb8f573f56178386d",
    "bytesTransferredOut": 2916452
   },
   "requestID": "A6116AAE6CE7637B",
   "eventID": "6a1c978a-b3f2-4704-a3d1-aa10abd3a6d6",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0443-prairie-water-shaft-assembly.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T16:53:50Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0420-cedar-falls-paper-baseplate.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 1072888,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "0e4ac315b1653cd0204449eb",
    "bytesTransferredOut": 0
   },
   "requestID": "5ACE32D8EC367C96",
   "eventID": "4f13fc37-7630-4a9d-98a6-e4f31d3b9582",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0420-cedar-falls-paper-baseplate.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T17:20:47Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0420-cedar-falls-paper-baseplate.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "9df5c2586d7ae363005ecf4a",
    "bytesTransferredOut": 8933203
   },
   "requestID": "11062C8EE42757B9",
   "eventID": "5d35b12a-af3c-4c63-98b1-92ae49453771",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0420-cedar-falls-paper-baseplate.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T18:07:02Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0388-tristate-mining-baseplate.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 3882605,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "2ee6ee5ffc6fec8142af775d",
    "bytesTransferredOut": 0
   },
   "requestID": "A218053100467E38",
   "eventID": "05c9c680-9246-4e46-9ace-a94c168e260a",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0388-tristate-mining-baseplate.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T19:24:53Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0473-bluestem-energy-volute-casting.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 7247052,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "60b8ad4b8c2e37d8954db21a",
    "bytesTransferredOut": 0
   },
   "requestID": "C00CE878BB580B33",
   "eventID": "5fd798e8-313d-4902-8a7f-202f7d4e7fac",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0473-bluestem-energy-volute-casting.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T20:43:54Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0334-heartland-dairy-pump-housing.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 5985502,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "a925dfe329872aced9b6cc54",
    "bytesTransferredOut": 0
   },
   "requestID": "F1011AE2DB80F575",
   "eventID": "61ac4e4e-58da-4bb5-a66d-be56db01ddba",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0334-heartland-dairy-pump-housing.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTQ6WENG7V2XRT",
    "userName": "anovak"
   },
   "eventTime": "2027-04-16T20:58:12Z",
   "eventSource": "sts.amazonaws.com",
   "eventName": "GetCallerIdentity",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "203.0.113.5",
   "userAgent": "aws-cli/2.15.30 Python/3.11.8 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": null,
   "responseElements": null,
   "requestID": "867C1D9D03F78E7A",
   "eventID": "062a9d89-30b1-4fee-8283-0cddc0572cf4",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sts.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTQ6WENG7V2XRT",
    "userName": "anovak"
   },
   "eventTime": "2027-04-16T20:58:40Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "ListObjects",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.5",
   "userAgent": "aws-cli/2.15.30 Python/3.11.8 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "prefix": "rfq/2027/",
    "list-type": "2"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "bytesTransferredOut": 48211
   },
   "requestID": "B21C0BFB6610B8A0",
   "eventID": "535f1c1c-9d46-4920-86e5-19294b458794",
   "readOnly": true,
   "resources": [
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTQ6WENG7V2XRT",
    "userName": "anovak"
   },
   "eventTime": "2027-04-16T20:59:10Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.5",
   "userAgent": "aws-cli/2.15.30 Python/3.11.8 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0410-bluestem-energy-motor-adapter.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "3886fbd444d046797039e068",
    "bytesTransferredOut": 906860
   },
   "requestID": "F3485B5EE4F8D573",
   "eventID": "67564d96-7780-4b95-b99a-6e41d391d4a2",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0410-bluestem-energy-motor-adapter.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTQ6WENG7V2XRT",
    "userName": "anovak"
   },
   "eventTime": "2027-04-16T20:59:31Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.5",
   "userAgent": "aws-cli/2.15.30 Python/3.11.8 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0392-bluestem-energy-volute-casting.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "24a39c276d87fb5d78a6c17b",
    "bytesTransferredOut": 2481580
   },
   "requestID": "B621505286A3B5E8",
   "eventID": "f91b1bd4-41ac-49cc-b78c-3d9440b13c52",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0392-bluestem-energy-volute-casting.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T21:13:04Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0334-heartland-dairy-pump-housing.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "8c7f9674a987dea8f2aee0f1",
    "bytesTransferredOut": 5528638
   },
   "requestID": "A872033697ABC33A",
   "eventID": "8f8b3857-189d-4277-9959-e24b8e5fbf5d",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0334-heartland-dairy-pump-housing.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T21:58:52Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0456-cedar-falls-paper-motor-adapter.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 5767655,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "12e2f6ee8bf2d29ad9bf9286",
    "bytesTransferredOut": 0
   },
   "requestID": "F9EC1B46AD2C9291",
   "eventID": "37d5dba5-6896-483f-bdad-7945c18b8108",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0456-cedar-falls-paper-motor-adapter.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T22:34:46Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0456-cedar-falls-paper-motor-adapter.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "33d50fe3ff5800c95ab455eb",
    "bytesTransferredOut": 5919597
   },
   "requestID": "C671679131D43B3B",
   "eventID": "0ba597f5-83ff-4118-bcf0-5422b89579a8",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0456-cedar-falls-paper-motor-adapter.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T23:10:09Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0311-prairie-water-bearing-frame.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 8081136,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "baaa2fa9faf32ee4ca91ce61",
    "bytesTransferredOut": 0
   },
   "requestID": "68F5AFCD5B84074C",
   "eventID": "64f78109-6808-4927-ba31-80ba8970208c",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0311-prairie-water-bearing-frame.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-16T23:56:37Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0412-riverbend-muni-pump-housing.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 5086801,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "709d5fd7f549fd8b3144817f",
    "bytesTransferredOut": 0
   },
   "requestID": "57A299F08B20BF7A",
   "eventID": "daab0090-aa2b-4704-8104-8e548685866e",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0412-riverbend-muni-pump-housing.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-17T00:35:42Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0412-riverbend-muni-pump-housing.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "3a55b337dda2726787767d31",
    "bytesTransferredOut": 4257193
   },
   "requestID": "D50E3983D289D477",
   "eventID": "f2d503aa-f823-4b95-a3cb-457bc5239e9c",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0412-riverbend-muni-pump-housing.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-17T06:58:59Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0426-ozark-agri-discharge-flange.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 7911294,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "7aa8a3466649ac74e03d889d",
    "bytesTransferredOut": 0
   },
   "requestID": "BB9ABD92DC9A27E6",
   "eventID": "363b1684-2d13-4e98-98c2-f008d2064476",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0426-ozark-agri-discharge-flange.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-17T14:39:11Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0327-heartland-dairy-discharge-flange.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 3530321,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "83cbe45cbe222449e13c15ec",
    "bytesTransferredOut": 0
   },
   "requestID": "96B43348C4F8E543",
   "eventID": "bd72c55b-b850-455f-a4ae-02a2810fed88",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0327-heartland-dairy-discharge-flange.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-17T15:10:14Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0398-bluestem-energy-seal-kit.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 7300035,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "e1538a75ec87880ae6ca15c4",
    "bytesTransferredOut": 0
   },
   "requestID": "0555D08569D94406",
   "eventID": "fe03f6ce-dc08-466c-bafc-5a27b0f1edb7",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0398-bluestem-energy-seal-kit.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-17T16:03:54Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0397-tristate-mining-impeller-rev-c.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 7027377,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "83b4e41f6c4152ffafb04ae7",
    "bytesTransferredOut": 0
   },
   "requestID": "5E2AA677F6812921",
   "eventID": "742c07d1-606c-4b18-8d90-33e2eb716449",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0397-tristate-mining-impeller-rev-c.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-17T16:24:30Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0397-tristate-mining-impeller-rev-c.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "f844c53b1287aa5087c715e2",
    "bytesTransferredOut": 3248248
   },
   "requestID": "D263598870414D74",
   "eventID": "2448eb8b-4c5f-4e2f-9557-d50ae5220d7b",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0397-tristate-mining-impeller-rev-c.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-17T19:00:58Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0406-tristate-mining-pump-housing.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 7467861,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "2453ae4c202051bff0230c35",
    "bytesTransferredOut": 0
   },
   "requestID": "C52095B7E140D452",
   "eventID": "e8798baa-6ab4-4d10-8687-cb8645387fa1",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0406-tristate-mining-pump-housing.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-17T19:22:01Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0406-tristate-mining-pump-housing.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "6ae071e515d5b3aca3137d01",
    "bytesTransferredOut": 8557626
   },
   "requestID": "C6CAFB9BF430F3A4",
   "eventID": "3cfcb199-d78b-48de-98a2-66f5a00ca170",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0406-tristate-mining-pump-housing.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-17T22:19:17Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0463-cedar-falls-paper-volute-casting.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 5832629,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "d42e0a29d7b29e28991ecbd3",
    "bytesTransferredOut": 0
   },
   "requestID": "4951328157FCA265",
   "eventID": "faa74fb9-137f-44bd-9d2b-42e53ba25421",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0463-cedar-falls-paper-volute-casting.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-18T04:22:26Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0315-gulfline-chem-wear-ring.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 8788810,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "aaf5e6c106fd6ade1abfebce",
    "bytesTransferredOut": 0
   },
   "requestID": "4D34B46170080CF1",
   "eventID": "ca8372a8-dba7-4c03-a222-6167425a568c",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0315-gulfline-chem-wear-ring.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-18T07:54:45Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0484-tristate-mining-pump-housing.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 1423845,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "0c80902441312bab3e59f330",
    "bytesTransferredOut": 0
   },
   "requestID": "53B78F4F64124AFA",
   "eventID": "6b3dd041-a101-4a0a-a7ec-4bde23e72152",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0484-tristate-mining-pump-housing.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTQ6WENG7V2XRT",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:05:12Z",
   "eventSource": "sts.amazonaws.com",
   "eventName": "GetCallerIdentity",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": null,
   "responseElements": null,
   "requestID": "517CC3385A47283E",
   "eventID": "17ed8655-2172-4f04-a507-555b1fd240d2",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sts.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTQ6WENG7V2XRT",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:05:40Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "ListBuckets",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "Host": "s3.amazonaws.com"
   },
   "responseElements": null,
   "requestID": "47991F9845A93DB8",
   "eventID": "a6bb138b-2459-46b4-9209-2541685760e6",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "s3.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTQ6WENG7V2XRT",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:06:20Z",
   "eventSource": "iam.amazonaws.com",
   "eventName": "ListAttachedUserPolicies",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "userName": "anovak"
   },
   "responseElements": null,
   "requestID": "4ABCCA35237968E1",
   "eventID": "2b59d170-3c1f-4041-93f9-e35162003145",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "iam.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTQ6WENG7V2XRT",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:06:51Z",
   "eventSource": "iam.amazonaws.com",
   "eventName": "ListGroupsForUser",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "userName": "anovak"
   },
   "responseElements": null,
   "requestID": "AA2C843A1580C7E7",
   "eventID": "cbe24a1c-6704-43bd-b207-d1f8a5bd3ac2",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "iam.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTQ6WENG7V2XRT",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:07:30Z",
   "eventSource": "iam.amazonaws.com",
   "eventName": "ListAccessKeys",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "userName": "anovak"
   },
   "responseElements": null,
   "requestID": "B88D11EA7D613DBA",
   "eventID": "e43d4c50-fcf3-40b0-9962-bd299c6afcd1",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "iam.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTQ6WENG7V2XRT",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:08:15Z",
   "eventSource": "iam.amazonaws.com",
   "eventName": "CreateUser",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "errorCode": "AccessDenied",
   "errorMessage": "User: arn:aws:iam::111122223333:user/anovak is not authorized to perform: iam:CreateUser on resource: arn:aws:iam::111122223333:user/kestrel-support because no identity-based policy allows the iam:CreateUser action",
   "requestParameters": {
    "userName": "kestrel-support"
   },
   "responseElements": null,
   "requestID": "CB32D193E7945345",
   "eventID": "f44a88b1-5f93-45cd-a90e-e140b21945fb",
   "readOnly": false,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "iam.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTQ6WENG7V2XRT",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:09:40Z",
   "eventSource": "iam.amazonaws.com",
   "eventName": "CreateAccessKey",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "userName": "anovak"
   },
   "responseElements": {
    "accessKey": {
     "userName": "anovak",
     "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
     "status": "Active",
     "createDate": "Apr 18, 2027, 8:09:40 AM"
    }
   },
   "requestID": "1E607DBA86524115",
   "eventID": "809c4b37-94ae-4dd8-b202-e208ebcb89a6",
   "readOnly": false,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "iam.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:11:02Z",
   "eventSource": "sts.amazonaws.com",
   "eventName": "GetCallerIdentity",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": null,
   "responseElements": null,
   "requestID": "2689E2063FAB597F",
   "eventID": "dcd234c4-e5a9-4036-89b5-67c51e6e3660",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sts.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:11:30Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "ListObjects",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "prefix": "rfq/2027/",
    "list-type": "2"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "bytesTransferredOut": 48211
   },
   "requestID": "B4E140FF233998BD",
   "eventID": "ec8e9d60-e913-4e48-9218-4e7057d80436",
   "readOnly": true,
   "resources": [
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:12:08Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0364-riverbend-muni-volute-casting.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "5841cdf2e516b855e038a9cc",
    "bytesTransferredOut": 15499378
   },
   "requestID": "32F3F2BE0B51D76B",
   "eventID": "d45a5148-8dad-4f12-a920-b02055cb6317",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0364-riverbend-muni-volute-casting.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:12:32Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0356-riverbend-muni-pump-housing.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "0d3dd5aaed794b8d3bcbbb78",
    "bytesTransferredOut": 18020508
   },
   "requestID": "44EDC1B27FBE306B",
   "eventID": "4cafad26-dce9-44c3-8cfc-e2afed55e2c2",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0356-riverbend-muni-pump-housing.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:13:07Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0356-heartland-dairy-impeller-rev-c.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "54fe91bbb5051c42e676bd25",
    "bytesTransferredOut": 12533303
   },
   "requestID": "DD2E76AE05D0B278",
   "eventID": "194b3bb5-63ca-4531-a12c-646e70278e6f",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0356-heartland-dairy-impeller-rev-c.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:13:35Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0372-bluestem-energy-discharge-flange.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "7898def25d24c0371081dddf",
    "bytesTransferredOut": 4089865
   },
   "requestID": "351352F41DC71E21",
   "eventID": "c0c10f47-aef7-4416-8881-c2fb229b23f0",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0372-bluestem-energy-discharge-flange.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:14:03Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0393-gulfline-chem-discharge-flange.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "5d51a2032a691ce26b65b75a",
    "bytesTransferredOut": 10689004
   },
   "requestID": "D56F63C91E9BE334",
   "eventID": "e7c4a193-1610-4386-91e0-846443608c9a",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0393-gulfline-chem-discharge-flange.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:14:29Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0458-prairie-water-bearing-frame.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "acb5ffff6b819cd39e5b08cb",
    "bytesTransferredOut": 17185588
   },
   "requestID": "E7B8961BD5E64580",
   "eventID": "999a5462-7036-41af-a2e7-9be7aca6d4f2",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0458-prairie-water-bearing-frame.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:14:57Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0450-bluestem-energy-impeller-rev-c.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "2298b99590dcd0f11e62d0d4",
    "bytesTransferredOut": 3441392
   },
   "requestID": "5711DB752C31C68C",
   "eventID": "e38607c1-83ad-414c-afad-57c3014df052",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0450-bluestem-energy-impeller-rev-c.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:15:23Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0487-tristate-mining-seal-kit.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "ef1896529b37e4173c769e7f",
    "bytesTransferredOut": 4705357
   },
   "requestID": "9B03D27B43F5C818",
   "eventID": "2eedb665-fe0d-43ab-9201-80f33e8e1ebb",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0487-tristate-mining-seal-kit.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:16:01Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0442-prairie-water-discharge-flange.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "ef734f075e5b22f0a036e8fb",
    "bytesTransferredOut": 582123
   },
   "requestID": "81140D9BC94A63DA",
   "eventID": "886ec801-2af9-4bbf-a9a1-0ff222171372",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0442-prairie-water-discharge-flange.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:16:21Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0380-cedar-falls-paper-volute-casting.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "4ae94110b04e05bde97a84a5",
    "bytesTransferredOut": 21177995
   },
   "requestID": "476E8A9DC8BA3EB8",
   "eventID": "12f4f6d2-fc2e-4cec-a808-fd21579d8f0f",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0380-cedar-falls-paper-volute-casting.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:16:56Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0428-tristate-mining-bearing-frame.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "5bc480b6ebb303126fd44835",
    "bytesTransferredOut": 14392982
   },
   "requestID": "16DD1990DFABD642",
   "eventID": "6f529987-957c-4c0a-9117-371d13bd7901",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0428-tristate-mining-bearing-frame.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:17:20Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0383-tristate-mining-discharge-flange.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "3a0548682118aaaff9319d27",
    "bytesTransferredOut": 12327851
   },
   "requestID": "2FFA96EB0061FB41",
   "eventID": "2c195266-c5b0-4e60-af43-1ba3be14520b",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0383-tristate-mining-discharge-flange.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:17:57Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0451-bluestem-energy-pump-housing.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "69f1f6aa4f2d0ab51c90056a",
    "bytesTransferredOut": 18114875
   },
   "requestID": "5033DFE2C070185D",
   "eventID": "f9d44722-62ef-46f3-9e57-ad2a20130637",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0451-bluestem-energy-pump-housing.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:18:19Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0432-riverbend-muni-motor-adapter.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "d94ba3699ce4b5e5fa31c937",
    "bytesTransferredOut": 4965210
   },
   "requestID": "B3F64188217DDB85",
   "eventID": "505dffa9-28ab-4192-8e96-769f6bc1446d",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0432-riverbend-muni-motor-adapter.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:18:51Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0435-ozark-agri-shaft-assembly.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "e810496949475ea5773c77d7",
    "bytesTransferredOut": 20355248
   },
   "requestID": "E7475D8FA1ECC9C3",
   "eventID": "d1c0c8d2-ca50-406f-a00d-c9ea7748af90",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0435-ozark-agri-shaft-assembly.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:19:15Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0311-bluestem-energy-seal-kit.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "e61c3269dcf6483a2c8bb687",
    "bytesTransferredOut": 17626310
   },
   "requestID": "3E8B88D15B743AD8",
   "eventID": "382cc002-5ae7-4e80-89b9-0167aa71f4a4",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0311-bluestem-energy-seal-kit.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:19:51Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0430-cedar-falls-paper-seal-kit.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "7ed0284f8215d9ae2e5b9d44",
    "bytesTransferredOut": 18870411
   },
   "requestID": "84062E83E595AB65",
   "eventID": "70be7d4f-5d50-4dfb-bd1f-857c48d6c914",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0430-cedar-falls-paper-seal-kit.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:20:14Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0388-riverbend-muni-pump-housing.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "0adc7897ed35ddf7a93c4e44",
    "bytesTransferredOut": 2432842
   },
   "requestID": "E7359620BB78E5BD",
   "eventID": "f35ee826-e82f-4ef7-bacb-817ed3bdc83e",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0388-riverbend-muni-pump-housing.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:20:43Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0362-ozark-agri-discharge-flange.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "09b3071c275505167a33c30f",
    "bytesTransferredOut": 4694967
   },
   "requestID": "18E87BA2C165A426",
   "eventID": "344dc3dd-f142-4b44-9bb0-7cd0784cf1fa",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0362-ozark-agri-discharge-flange.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:21:18Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0373-riverbend-muni-seal-kit.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "d6f5046e8bafddd8ae4b4e41",
    "bytesTransferredOut": 14186165
   },
   "requestID": "7A15EC979242CA88",
   "eventID": "aff0790e-6576-4261-b83c-746ed22e5db8",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0373-riverbend-muni-seal-kit.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:21:45Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0390-prairie-water-discharge-flange.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "514a3d2e0f5eca4fb8b64cc2",
    "bytesTransferredOut": 14997669
   },
   "requestID": "5345E1AB11F7B481",
   "eventID": "174d2e12-29b9-439e-8945-bc1ce6add1e4",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0390-prairie-water-discharge-flange.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:22:15Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0483-tristate-mining-bearing-frame.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "fa54d7ec01227492c5c8b4a2",
    "bytesTransferredOut": 20292272
   },
   "requestID": "50C3E9A3FA36EB8E",
   "eventID": "e8fbbaa4-1a0b-4c25-bf7f-6bd00b359999",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0483-tristate-mining-bearing-frame.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:22:45Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0322-heartland-dairy-seal-kit.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "51827a7b9c10a558999aea94",
    "bytesTransferredOut": 7958955
   },
   "requestID": "83592C2A587AE025",
   "eventID": "5a9ee409-7b16-4a77-80d8-6b744c071e45",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0322-heartland-dairy-seal-kit.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:23:10Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0378-cedar-falls-paper-pump-housing.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "9cf58a6677152dfe4843d9b0",
    "bytesTransferredOut": 14928408
   },
   "requestID": "C543A7B52BFBC847",
   "eventID": "b87a5366-94d5-43b7-ab1f-d95448c2cc8e",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0378-cedar-falls-paper-pump-housing.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:23:41Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0355-ozark-agri-motor-adapter.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "64791fef5ac248c20a429568",
    "bytesTransferredOut": 14831946
   },
   "requestID": "81BEC8F7A4E03F2D",
   "eventID": "d9446900-6b34-4a81-9c3c-7070124204ee",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0355-ozark-agri-motor-adapter.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:24:12Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0446-heartland-dairy-discharge-flange.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "e87e9bc13ed6df498b26f54a",
    "bytesTransferredOut": 10677231
   },
   "requestID": "212EAC3A628F9E77",
   "eventID": "68efe237-1a17-4829-996b-1c661015d89f",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0446-heartland-dairy-discharge-flange.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:24:43Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0455-heartland-dairy-volute-casting.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "0b3716b31878c57a3a700b25",
    "bytesTransferredOut": 10258215
   },
   "requestID": "A70012A60525E682",
   "eventID": "6cd85bae-e3fe-4c4e-9c3b-eb969eff2ada",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0455-heartland-dairy-volute-casting.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:25:10Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0422-cedar-falls-paper-wear-ring.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "7313bb06c2a070bbdfe3fe3a",
    "bytesTransferredOut": 8082708
   },
   "requestID": "F5A5D19D982B4D74",
   "eventID": "b58e31a2-64ee-4c9f-ae28-32bbb01f6eb2",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0422-cedar-falls-paper-wear-ring.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:25:37Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0430-ozark-agri-shaft-assembly.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "ad97eecaf85c76399d04bed2",
    "bytesTransferredOut": 14274070
   },
   "requestID": "D279A0C9BF9E9768",
   "eventID": "5b9f9a0b-b964-4297-b6a8-961b00cef3ca",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0430-ozark-agri-shaft-assembly.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:26:01Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0429-bluestem-energy-motor-adapter.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "991f53946eaac5ac5fa33ab7",
    "bytesTransferredOut": 6288934
   },
   "requestID": "8FF718F4EF03C088",
   "eventID": "ff581e34-25eb-40ad-af4c-e4791de14b40",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0429-bluestem-energy-motor-adapter.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:26:31Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0323-gulfline-chem-shaft-assembly.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "a3668390fcf64d522ce80fa1",
    "bytesTransferredOut": 3196079
   },
   "requestID": "0EDD20B7507CA833",
   "eventID": "88e92930-42a4-4820-88ff-64af91f16973",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0323-gulfline-chem-shaft-assembly.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:27:04Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0322-heartland-dairy-shaft-assembly.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "c6b836db34af6f8ae77cff6d",
    "bytesTransferredOut": 11155088
   },
   "requestID": "02D4F14940011D23",
   "eventID": "7586f8fe-fada-4dd0-a5a1-b598f32b03ee",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0322-heartland-dairy-shaft-assembly.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:27:31Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0424-tristate-mining-volute-casting.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "c4cd8c119f71c687ab698e82",
    "bytesTransferredOut": 1690681
   },
   "requestID": "FBA9FC2B43EC654B",
   "eventID": "6762dd43-5f19-4dce-8b09-b25df49c2223",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0424-tristate-mining-volute-casting.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:28:05Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0359-tristate-mining-baseplate.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "754380ae1da324a1f023b403",
    "bytesTransferredOut": 4543615
   },
   "requestID": "0B40CA67A3BCB5CE",
   "eventID": "40cb076b-f55d-44ca-ac87-c062c9aa5248",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0359-tristate-mining-baseplate.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:28:32Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0376-riverbend-muni-baseplate.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "1a494cd3d1e24adf8fb8a98c",
    "bytesTransferredOut": 15236931
   },
   "requestID": "9287E61B6E778521",
   "eventID": "f1700b92-b3b2-444c-8a08-baaf900242ed",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0376-riverbend-muni-baseplate.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:28:58Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0395-prairie-water-discharge-flange.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "bff8071a6def58903019954c",
    "bytesTransferredOut": 4402195
   },
   "requestID": "38E8750EEE848FD9",
   "eventID": "e8c5c38f-d866-4c8d-884d-afea0bee35bd",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0395-prairie-water-discharge-flange.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:29:31Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0471-cedar-falls-paper-impeller-rev-c.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "01bbb3dac10c7f31df9928a5",
    "bytesTransferredOut": 10754538
   },
   "requestID": "996387C3089D6934",
   "eventID": "6de4f8a2-3854-4ffb-8a19-fbdd3e910af7",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0471-cedar-falls-paper-impeller-rev-c.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-18T08:29:54Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "192.0.2.147",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0376-ozark-agri-discharge-flange.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "75f488f1555f3df958c0d19d",
    "bytesTransferredOut": 10363668
   },
   "requestID": "16F8BEF0F55ECC0B",
   "eventID": "eec5fabc-39e9-48da-951b-fde06f328fdc",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0376-ozark-agri-discharge-flange.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-18T09:49:49Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0438-cedar-falls-paper-baseplate.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 3341481,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "27331c03f3f9227c4565f432",
    "bytesTransferredOut": 0
   },
   "requestID": "5C030F4BF4F828F4",
   "eventID": "a1ccf732-52ef-4031-85ca-5d46a0cff720",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0438-cedar-falls-paper-baseplate.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-18T10:24:29Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0438-cedar-falls-paper-baseplate.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "f9aa5659041d4fbaa88a0b54",
    "bytesTransferredOut": 5347721
   },
   "requestID": "C4D727564C4A2D66",
   "eventID": "16923576-3269-41c1-8578-c19291a955b2",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0438-cedar-falls-paper-baseplate.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-18T12:36:19Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0325-bluestem-energy-motor-adapter.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 4050608,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "ccc096db5e270b5ac722ce32",
    "bytesTransferredOut": 0
   },
   "requestID": "C545623CE00F2963",
   "eventID": "c76fedc9-e6e6-47d0-8cd0-add6ddbc6779",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0325-bluestem-energy-motor-adapter.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-18T21:26:13Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0448-cedar-falls-paper-bearing-frame.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 7286163,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "1933d6e50391a7ccc7f2b5e4",
    "bytesTransferredOut": 0
   },
   "requestID": "B7E0A78DD998EBAB",
   "eventID": "ad48d9b6-7278-4ecd-8eb2-1c61457e872a",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0448-cedar-falls-paper-bearing-frame.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-19T02:47:55Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0405-gulfline-chem-pump-housing.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 5299171,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "b4e495ef10bd0fdb8419ef37",
    "bytesTransferredOut": 0
   },
   "requestID": "EE59530E3B4F151C",
   "eventID": "de50a70a-f33d-4b79-9939-1edd87cf2d8f",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0405-gulfline-chem-pump-housing.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:19:50Z",
   "eventSource": "sts.amazonaws.com",
   "eventName": "GetCallerIdentity",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": null,
   "responseElements": null,
   "requestID": "C427D8931C1402F0",
   "eventID": "51b2b3ef-1781-4f0b-bfce-ff76c75fb778",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sts.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:20:10Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "ListObjects",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "prefix": "rfq/2027/",
    "list-type": "2"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "bytesTransferredOut": 48211
   },
   "requestID": "B95856BC3DA0B76B",
   "eventID": "a74db6e1-6a65-443b-b9e0-481f9c50f713",
   "readOnly": true,
   "resources": [
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:20:46Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0397-cedar-falls-paper-pump-housing.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "527c60488a33966ef3ee79df",
    "bytesTransferredOut": 1625399
   },
   "requestID": "9742149A0D272E8D",
   "eventID": "8d490c1b-0795-477d-8c42-a8f1421b3f3c",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0397-cedar-falls-paper-pump-housing.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:21:49Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0441-tristate-mining-baseplate.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "b98c941d94bff29f17e5316e",
    "bytesTransferredOut": 17548165
   },
   "requestID": "24A9773FEAF1E539",
   "eventID": "7e6b7cd0-63ba-48f8-8f52-227a3c3def1c",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0441-tristate-mining-baseplate.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:22:42Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0325-bluestem-energy-shaft-assembly.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "3351a3edfc6409a4c66e3582",
    "bytesTransferredOut": 11381924
   },
   "requestID": "639977850CADAEB1",
   "eventID": "a8757237-505b-4add-b128-4a666e22824f",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0325-bluestem-energy-shaft-assembly.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:23:52Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0372-ozark-agri-baseplate.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "5892071476d66a9808da0692",
    "bytesTransferredOut": 8483913
   },
   "requestID": "7141E4154CFE625D",
   "eventID": "cec0b2f5-282c-4ee0-8ae7-7a0efbee9ad0",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0372-ozark-agri-baseplate.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:24:52Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0338-bluestem-energy-volute-casting.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "a7e118cfc25f791b31e03684",
    "bytesTransferredOut": 15020919
   },
   "requestID": "875B996D36F2BC09",
   "eventID": "0b73aafc-ca1c-4892-9fa2-985f2dd4795d",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0338-bluestem-energy-volute-casting.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:25:52Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0385-gulfline-chem-discharge-flange.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "2af4f8e9bfd429d42c4b34a7",
    "bytesTransferredOut": 5829229
   },
   "requestID": "97E46B9C82B000C6",
   "eventID": "180fff7d-43fe-4bec-87d7-d452c7f9342f",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0385-gulfline-chem-discharge-flange.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:26:51Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0415-gulfline-chem-pump-housing.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "649897cf80ef28b3008701c2",
    "bytesTransferredOut": 20094580
   },
   "requestID": "C50E433C1D138E11",
   "eventID": "9ec6d865-0890-4c9d-9bbc-4fe27e1e982f",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0415-gulfline-chem-pump-housing.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:27:56Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0360-ozark-agri-wear-ring.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "c1a7185c2d880973661874f0",
    "bytesTransferredOut": 7800942
   },
   "requestID": "B642B13066968147",
   "eventID": "8e299734-8e9a-4c0a-99c3-4df50f3e6e81",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0360-ozark-agri-wear-ring.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:28:51Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0467-bluestem-energy-seal-kit.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "e9a7b7e811ff1448845826b8",
    "bytesTransferredOut": 3268141
   },
   "requestID": "ACDCF58D67B0D3E4",
   "eventID": "11368e8e-fedf-42f7-aa71-9a9e383cf590",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0467-bluestem-energy-seal-kit.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:29:50Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0320-cedar-falls-paper-bearing-frame.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "3570a0e9a75d0706f2478576",
    "bytesTransferredOut": 4782723
   },
   "requestID": "24E38FEE5907CA13",
   "eventID": "1c1ac033-1400-4a79-ac5d-ca2bbd98a2bb",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0320-cedar-falls-paper-bearing-frame.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:30:52Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0455-gulfline-chem-motor-adapter.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "07aa827dc4f67117f9e7cf71",
    "bytesTransferredOut": 6094012
   },
   "requestID": "1B1DC08F6BCD76DF",
   "eventID": "a1189c00-17e2-4366-8af2-b9775fe0286f",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0455-gulfline-chem-motor-adapter.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:32:00Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0404-heartland-dairy-pump-housing.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "acccbdd643ac65ff75242c76",
    "bytesTransferredOut": 13307027
   },
   "requestID": "9423FFE2426DF7BE",
   "eventID": "fb02efbc-d5a1-4131-a73b-d6f397d4c45b",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0404-heartland-dairy-pump-housing.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:32:58Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0362-ozark-agri-volute-casting.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "1a14b74752c2d4a025eec7c0",
    "bytesTransferredOut": 1646643
   },
   "requestID": "47ADAD9D70F21EE1",
   "eventID": "c622d037-882f-4dfd-b9d6-956c84e28768",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0362-ozark-agri-volute-casting.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:33:58Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0356-gulfline-chem-pump-housing.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "8257ae4cadb0273091670046",
    "bytesTransferredOut": 5148931
   },
   "requestID": "05682E9255B6DD32",
   "eventID": "555175df-3e65-41aa-88d3-09bf6c5eb23c",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0356-gulfline-chem-pump-housing.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:34:56Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0383-gulfline-chem-impeller-rev-c.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "9079eceb7e53cb3b0ef2ef1c",
    "bytesTransferredOut": 2032138
   },
   "requestID": "4CE08698C1822441",
   "eventID": "7d09dd2f-b54c-4888-ba2d-a94f8b851374",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0383-gulfline-chem-impeller-rev-c.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:35:55Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0385-riverbend-muni-motor-adapter.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "aa9a97ea382e6bb3dad736d1",
    "bytesTransferredOut": 5124848
   },
   "requestID": "259BAE43C2EC2DF4",
   "eventID": "33654d8a-cb66-4395-a5c9-f100a8d9e6f8",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0385-riverbend-muni-motor-adapter.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:37:01Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0470-tristate-mining-pump-housing.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "695e6587e09602f006d24a7c",
    "bytesTransferredOut": 634307
   },
   "requestID": "48FB7475D67D4CA3",
   "eventID": "a3659da9-f7ed-41d0-9860-db78e503976e",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0470-tristate-mining-pump-housing.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:37:57Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0342-tristate-mining-seal-kit.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "a42d5d52bb46363cd728fd2b",
    "bytesTransferredOut": 10809160
   },
   "requestID": "C8A88503DDCC6490",
   "eventID": "224cbeb1-f8a6-458a-a11f-b1adfadfa8f6",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0342-tristate-mining-seal-kit.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:39:05Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0362-riverbend-muni-motor-adapter.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "780de389cdf5db6be244aad6",
    "bytesTransferredOut": 15422009
   },
   "requestID": "303FCD41BB543D10",
   "eventID": "cba22056-b947-497f-aee6-889151630bf9",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0362-riverbend-muni-motor-adapter.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:40:07Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0481-cedar-falls-paper-seal-kit.step"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "48195c11636a24424062c9b0",
    "bytesTransferredOut": 10205577
   },
   "requestID": "1C7F93D6D9A9CFDC",
   "eventID": "7bf1cbaa-4ebe-499f-8908-ab2915df3850",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0481-cedar-falls-paper-seal-kit.step"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:41:07Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0451-cedar-falls-paper-impeller-rev-c.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "5c35e5211cf9aee7ae03b46b",
    "bytesTransferredOut": 9518639
   },
   "requestID": "FD5ABC90E41CB60F",
   "eventID": "ad2d0c20-2524-405f-bede-97d4ed2eaea2",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0451-cedar-falls-paper-impeller-rev-c.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:42:10Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0442-cedar-falls-paper-bearing-frame.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "f5de8bc482c37205dd00cfee",
    "bytesTransferredOut": 4632450
   },
   "requestID": "7DAC4729CD215F16",
   "eventID": "44c81d0e-0e6e-4b76-b24c-57157f51c204",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0442-cedar-falls-paper-bearing-frame.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:43:05Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0330-heartland-dairy-volute-casting.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "b2f68413c59fb60d8781a286",
    "bytesTransferredOut": 495549
   },
   "requestID": "B927A002AB55DDFD",
   "eventID": "9be28c3e-e77f-4a5d-be08-cc88194a728e",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0330-heartland-dairy-volute-casting.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTJX2PLM7QW3EVN",
    "arn": "arn:aws:iam::111122223333:user/anovak",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTR5ZB3MXH7QWE",
    "userName": "anovak"
   },
   "eventTime": "2027-04-19T11:44:11Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.112",
   "userAgent": "aws-cli/2.13.25 Python/3.11.5 Windows/10 exe/AMD64 prompt/off",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0449-cedar-falls-paper-wear-ring.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "7eddd2467938fdb4a7050fc4",
    "bytesTransferredOut": 13218581
   },
   "requestID": "98A2A43E8692FFA8",
   "eventID": "a0f5ee42-830e-4105-bc7b-3369c073eb5f",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0449-cedar-falls-paper-wear-ring.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-19T12:26:12Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0466-bluestem-energy-baseplate.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 2010997,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "1fb53849e6b5601e49dbb6b9",
    "bytesTransferredOut": 0
   },
   "requestID": "264F506867B08E87",
   "eventID": "e1bb77fb-8c0e-47ae-a3d2-1bf781f93438",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0466-bluestem-energy-baseplate.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-19T13:15:58Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0466-bluestem-energy-baseplate.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "d0479557c0fc4aeea25aae00",
    "bytesTransferredOut": 2776653
   },
   "requestID": "CDB83DC5FB323E7E",
   "eventID": "4a03fc3f-408d-447b-a717-99f9edc08f46",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0466-bluestem-energy-baseplate.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-19T13:43:23Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/03/RFQ-27-0383-gulfline-chem-motor-adapter.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 4073945,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "67c22a73f58b8a7c3997bfc8",
    "bytesTransferredOut": 0
   },
   "requestID": "CA7D3BF794EA4F77",
   "eventID": "bbdc93de-f14e-4d6f-bc7d-de045346aa9c",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/03/RFQ-27-0383-gulfline-chem-motor-adapter.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-19T14:13:09Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0408-bluestem-energy-volute-casting.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 6782507,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "a6c0bb4c5464d0561efdd97b",
    "bytesTransferredOut": 0
   },
   "requestID": "7C11BDE478FB659D",
   "eventID": "6db57e3a-ff29-4797-99f2-962604c3450d",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0408-bluestem-energy-volute-casting.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTCI7PORTAL2Q8M",
    "arn": "arn:aws:iam::111122223333:user/svc_portal_ci",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTCI3RELW5ZQ7N",
    "userName": "svc_portal_ci"
   },
   "eventTime": "2027-04-19T14:31:02Z",
   "eventSource": "sts.amazonaws.com",
   "eventName": "GetCallerIdentity",
   "awsRegion": "us-east-1",
   "sourceIPAddress": "203.0.113.5",
   "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/5.15 exe/x86_64.ubuntu.22 prompt/off",
   "requestParameters": null,
   "responseElements": null,
   "requestID": "DE917BF00AC81D99",
   "eventID": "77c3e4fe-b32b-4983-bdcb-ce8fbbebef29",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "sts.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.09",
   "userIdentity": {
    "type": "IAMUser",
    "principalId": "AIDA4KSTCI7PORTAL2Q8M",
    "arn": "arn:aws:iam::111122223333:user/svc_portal_ci",
    "accountId": "111122223333",
    "accessKeyId": "AKIA4KSTCI3RELW5ZQ7N",
    "userName": "svc_portal_ci"
   },
   "eventTime": "2027-04-19T14:31:24Z",
   "eventSource": "ec2.amazonaws.com",
   "eventName": "DescribeInstances",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "203.0.113.5",
   "userAgent": "aws-cli/2.15.30 Python/3.11.8 Linux/5.15 exe/x86_64.ubuntu.22 prompt/off",
   "requestParameters": {
    "instancesSet": {},
    "filterSet": {
     "items": [
      {
       "name": "tag:Name",
       "valueSet": {
        "items": [
         {
          "value": "kestrel-portal-web-*"
         }
        ]
       }
      }
     ]
    }
   },
   "responseElements": null,
   "requestID": "7F3268CCFDEC333B",
   "eventID": "8c65a3c5-711c-4885-a9db-e1281cea85fc",
   "readOnly": true,
   "eventType": "AwsApiCall",
   "managementEvent": true,
   "recipientAccountId": "111122223333",
   "eventCategory": "Management",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "ec2.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-19T14:39:07Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "PutObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0347-tristate-mining-discharge-flange.pdf"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 5583248,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "b5d0283042eaeaaccb253cb0",
    "bytesTransferredOut": 0
   },
   "requestID": "3060D1F4949DAADA",
   "eventID": "51d0c24c-07ba-4e9b-9a86-85a24ae0e2ad",
   "readOnly": false,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0347-tristate-mining-discharge-flange.pdf"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  },
  {
   "eventVersion": "1.10",
   "userIdentity": {
    "type": "AssumedRole",
    "principalId": "AROA4KSTPORTALAPP7Q2W:i-0a1b2c3d4e5f60718",
    "arn": "arn:aws:sts::111122223333:assumed-role/kestrel-portal-app-role/i-0a1b2c3d4e5f60718",
    "accountId": "111122223333",
    "accessKeyId": "ASIA4KSTP0RTALAPP7QW",
    "sessionContext": {
     "sessionIssuer": {
      "type": "Role",
      "principalId": "AROA4KSTPORTALAPP7Q2W",
      "arn": "arn:aws:iam::111122223333:role/kestrel-portal-app-role",
      "accountId": "111122223333",
      "userName": "kestrel-portal-app-role"
     },
     "attributes": {
      "creationDate": "2027-04-15T06:00:00Z",
      "mfaAuthenticated": "false"
     },
     "ec2RoleDelivery": "2.0"
    }
   },
   "eventTime": "2027-04-19T14:54:15Z",
   "eventSource": "s3.amazonaws.com",
   "eventName": "GetObject",
   "awsRegion": "us-east-2",
   "sourceIPAddress": "10.100.12.41",
   "userAgent": "[aws-sdk-java/2.25.12 Linux/5.10 OpenJDK_64-Bit_Server_VM/17.0.10]",
   "requestParameters": {
    "bucketName": "kestrel-portal-uploads",
    "Host": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com",
    "key": "rfq/2027/04/RFQ-27-0408-bluestem-energy-volute-casting.dwg"
   },
   "responseElements": null,
   "additionalEventData": {
    "SignatureVersion": "SigV4",
    "CipherSuite": "TLS_AES_128_GCM_SHA256",
    "bytesTransferredIn": 0,
    "AuthenticationMethod": "AuthHeader",
    "x-amz-id-2": "ba915a44ef01d29d994c585b",
    "bytesTransferredOut": 7256254
   },
   "requestID": "D7A2F9283B0C0C9C",
   "eventID": "c869078b-cb26-4ba8-8238-3d4603124d0d",
   "readOnly": true,
   "resources": [
    {
     "type": "AWS::S3::Object",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads/rfq/2027/04/RFQ-27-0408-bluestem-energy-volute-casting.dwg"
    },
    {
     "accountId": "111122223333",
     "type": "AWS::S3::Bucket",
     "ARN": "arn:aws:s3:::kestrel-portal-uploads"
    }
   ],
   "eventType": "AwsApiCall",
   "managementEvent": false,
   "recipientAccountId": "111122223333",
   "eventCategory": "Data",
   "tlsDetails": {
    "tlsVersion": "TLSv1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "clientProvidedHostHeader": "kestrel-portal-uploads.s3.us-east-2.amazonaws.com"
   }
  }
 ]
});
