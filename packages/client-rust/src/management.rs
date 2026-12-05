//! The management API (`/api/v1/*`): organizations, memberships, roles and invitations.
//! Every call authenticates with the app token; see [`BouncerClient::management`].

use crate::client::{BouncerClient, read_text};
use crate::error::BouncerError;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Header naming the user (pairwise `sub`) an app-token call acts for.
pub const ACT_SUB_HEADER: &str = "Bouncer-Act-Sub";

/// Characters escaped in a path segment: everything except RFC 3986 unreserved characters.
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleSlugRef {
    pub slug: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Organization {
    pub object: String,
    pub id: String,
    pub name: String,
    pub slug: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub auto_join_domains: bool,
    #[serde(default)]
    pub metadata: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgMembershipSummary {
    pub object: String,
    pub id: String,
    pub organization_id: String,
    pub status: String,
    pub role: RoleSlugRef,
    #[serde(default)]
    pub roles: Vec<RoleSlugRef>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub custom_attributes: BTreeMap<String, serde_json::Value>,
}

/// An organization and, when acting for a user, that user's membership in it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgEntry {
    pub organization: Organization,
    #[serde(default)]
    pub membership: Option<OrgMembershipSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgWithMembership {
    #[serde(flatten)]
    pub organization: Organization,
    #[serde(default)]
    pub membership: Option<OrgMembershipSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgMember {
    pub object: String,
    pub id: String,
    pub organization_id: String,
    pub user_sub: Option<String>,
    pub status: String,
    pub role: RoleSlugRef,
    #[serde(default)]
    pub roles: Vec<RoleSlugRef>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub custom_attributes: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgRole {
    pub object: String,
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(rename = "type")]
    pub role_type: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub permissions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgRolesList {
    pub default_role: String,
    pub multiple_roles: bool,
    pub roles: Vec<OrgRole>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgInvitation {
    pub object: String,
    pub id: String,
    pub organization_id: String,
    pub invited_hint: String,
    pub role_slug: String,
    #[serde(default)]
    pub role_slugs: Vec<String>,
    pub state: String,
    #[serde(default)]
    pub accept_invitation_url: Option<String>,
    #[serde(default)]
    pub expires_at: i64,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub accepted_at: Option<i64>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct CreateOrgParams {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_join_domains: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, serde_json::Value>>,
    /// When acting as the app (no acting user): seed this email as the org's first admin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_email: Option<String>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct UpdateOrgParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_join_domains: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<BTreeMap<String, serde_json::Value>>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct AddOrgMemberParams {
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_slugs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_attributes: Option<BTreeMap<String, serde_json::Value>>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct UpdateOrgMemberParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_slugs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_attributes: Option<BTreeMap<String, serde_json::Value>>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct UpsertOrgRoleParams {
    pub slug: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub permissions: Vec<String>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct CreateOrgInvitationParams {
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_slugs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_in_days: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send_email: Option<bool>,
}

#[derive(Deserialize)]
struct ListResponse<T> {
    data: Vec<T>,
}

/// `/api/v1/` followed by `segments`, each percent-encoded as one path segment.
fn api_path(segments: &[&str]) -> Result<String, BouncerError> {
    let mut path = String::from("/api/v1");
    for segment in segments {
        // `.` and `..` (even percent-encoded) are dot-segments a URL parser collapses.
        if segment.is_empty() || *segment == "." || *segment == ".." {
            return Err(BouncerError::api(
                "invalid_request",
                format!("invalid id in API path: {segment:?}"),
            ));
        }
        path.push('/');
        path.extend(utf8_percent_encode(segment, PATH_SEGMENT));
    }
    Ok(path)
}

impl BouncerClient {
    /// The management API, authenticated with the app token. With `act_sub` (a user's pairwise
    /// `sub`) calls act for that user (`Bouncer-Act-Sub`); without it they run as the app.
    /// Web apps only.
    pub fn management<'a>(&'a self, act_sub: Option<&'a str>) -> Management<'a> {
        Management {
            client: self,
            act_sub,
        }
    }
}

/// Management API calls, as the app or acting for one user. See [`BouncerClient::management`].
#[derive(Clone, Copy)]
pub struct Management<'a> {
    client: &'a BouncerClient,
    act_sub: Option<&'a str>,
}

impl Management<'_> {
    async fn send(
        &self,
        method: &Method,
        path: &str,
        body: Option<&[u8]>,
        token: &str,
    ) -> Result<reqwest::Response, BouncerError> {
        let mut req = self
            .client
            .http
            .request(method.clone(), format!("{}{path}", self.client.issuer))
            .bearer_auth(token)
            .header("Accept", "application/json");
        if let Some(sub) = self.act_sub {
            req = req.header(ACT_SUB_HEADER, sub);
        }
        if let Some(body) = body {
            req = req
                .header("Content-Type", "application/json")
                .body(body.to_vec());
        }
        Ok(req.send().await?)
    }

    /// Sends a request with the app token, retrying once with a fresh token on 401.
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<String, BouncerError> {
        // An empty sub (e.g. a missing session subject) must never fall back to acting as the app.
        if self.act_sub.is_some_and(|sub| sub.trim().is_empty()) {
            return Err(BouncerError::api(
                "invalid_request",
                "act_sub must be a non-empty pairwise sub",
            ));
        }
        let body = body.map(serde_json::to_vec).transpose()?;
        let token = self.client.app_token().await?;
        let mut res = self.send(&method, path, body.as_deref(), &token).await?;
        if res.status() == StatusCode::UNAUTHORIZED {
            let fresh = self.client.app_token_replacing(Some(&token)).await?;
            res = self.send(&method, path, body.as_deref(), &fresh).await?;
        }
        read_text(res, "api_error").await
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, BouncerError> {
        let text = self.request(Method::GET, path, None::<&()>).await?;
        Ok(serde_json::from_str(&text)?)
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, BouncerError> {
        let text = self.request(method, path, Some(body)).await?;
        Ok(serde_json::from_str(&text)?)
    }

    async fn delete(&self, path: &str) -> Result<(), BouncerError> {
        self.request(Method::DELETE, path, None::<&()>)
            .await
            .map(drop)
    }

    /// The app's organizations, or with an acting user, that user's organizations.
    pub async fn list_orgs(&self) -> Result<Vec<OrgEntry>, BouncerError> {
        let list: ListResponse<OrgEntry> = self.get(&api_path(&["orgs"])?).await?;
        Ok(list.data)
    }

    pub async fn create_org(
        &self,
        params: &CreateOrgParams,
    ) -> Result<OrgWithMembership, BouncerError> {
        self.send_json(Method::POST, &api_path(&["orgs"])?, params)
            .await
    }

    pub async fn get_org(&self, org_id: &str) -> Result<OrgWithMembership, BouncerError> {
        self.get(&api_path(&["orgs", org_id])?).await
    }

    pub async fn update_org(
        &self,
        org_id: &str,
        params: &UpdateOrgParams,
    ) -> Result<Organization, BouncerError> {
        self.send_json(Method::PATCH, &api_path(&["orgs", org_id])?, params)
            .await
    }

    pub async fn delete_org(&self, org_id: &str) -> Result<(), BouncerError> {
        self.delete(&api_path(&["orgs", org_id])?).await
    }

    pub async fn list_org_members(&self, org_id: &str) -> Result<Vec<OrgMember>, BouncerError> {
        let list: ListResponse<OrgMember> =
            self.get(&api_path(&["orgs", org_id, "members"])?).await?;
        Ok(list.data)
    }

    pub async fn add_org_member(
        &self,
        org_id: &str,
        params: &AddOrgMemberParams,
    ) -> Result<OrgMember, BouncerError> {
        self.send_json(
            Method::POST,
            &api_path(&["orgs", org_id, "members"])?,
            params,
        )
        .await
    }

    pub async fn update_org_member(
        &self,
        org_id: &str,
        member_id: &str,
        params: &UpdateOrgMemberParams,
    ) -> Result<OrgMember, BouncerError> {
        self.send_json(
            Method::PATCH,
            &api_path(&["orgs", org_id, "members", member_id])?,
            params,
        )
        .await
    }

    pub async fn remove_org_member(
        &self,
        org_id: &str,
        member_id: &str,
    ) -> Result<(), BouncerError> {
        self.delete(&api_path(&["orgs", org_id, "members", member_id])?)
            .await
    }

    pub async fn list_org_roles(&self, org_id: &str) -> Result<OrgRolesList, BouncerError> {
        self.get(&api_path(&["orgs", org_id, "roles"])?).await
    }

    pub async fn upsert_org_role(
        &self,
        org_id: &str,
        params: &UpsertOrgRoleParams,
    ) -> Result<OrgRole, BouncerError> {
        self.send_json(Method::POST, &api_path(&["orgs", org_id, "roles"])?, params)
            .await
    }

    pub async fn delete_org_role(&self, org_id: &str, slug: &str) -> Result<(), BouncerError> {
        self.delete(&api_path(&["orgs", org_id, "roles", slug])?)
            .await
    }

    pub async fn list_org_invitations(
        &self,
        org_id: &str,
    ) -> Result<Vec<OrgInvitation>, BouncerError> {
        let list: ListResponse<OrgInvitation> = self
            .get(&api_path(&["orgs", org_id, "invitations"])?)
            .await?;
        Ok(list.data)
    }

    pub async fn create_org_invitation(
        &self,
        org_id: &str,
        params: &CreateOrgInvitationParams,
    ) -> Result<OrgInvitation, BouncerError> {
        self.send_json(
            Method::POST,
            &api_path(&["orgs", org_id, "invitations"])?,
            params,
        )
        .await
    }

    pub async fn revoke_org_invitation(
        &self,
        org_id: &str,
        invitation_id: &str,
    ) -> Result<(), BouncerError> {
        self.delete(&api_path(&["orgs", org_id, "invitations", invitation_id])?)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_each_path_segment() {
        assert_eq!(
            api_path(&["orgs", "org_1/../x?y#z", "members", "mem 1%"]).unwrap(),
            "/api/v1/orgs/org_1%2F..%2Fx%3Fy%23z/members/mem%201%25"
        );
        assert_eq!(
            api_path(&["orgs", "Org-1._~"]).unwrap(),
            "/api/v1/orgs/Org-1._~"
        );
        for bad in ["", ".", ".."] {
            assert_eq!(
                api_path(&["orgs", bad]).unwrap_err().code(),
                Some("invalid_request")
            );
        }
    }
}
