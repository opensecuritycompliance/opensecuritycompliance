package oktaconnector

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type APIKey struct {
	APIKey string `json:"aPIKey" yaml:"APIKey"`
}

type UserDefinedCredentials struct {
	APIKey APIKey `json:"aPIKey" yaml:"APIKey"`
}

type OktaConnector struct {
	AppURL                 string                  `json:"appURL" yaml:"appURL"`
	AppPort                int                     `json:"appPort" yaml:"port"`
	Ipv4Address            string                  `json:"ipv4Address" yaml:"ipv4Address"`
	Ipv6Address            string                  `json:"ipv6Address" yaml:"ipv6Address"`
	UserDefinedCredentials *UserDefinedCredentials `json:"userDefinedCredentials" yaml:"userDefinedCredentials"`
}

func (thisObj *OktaConnector) Validate() (bool, error) {
	if strings.Contains(thisObj.AppURL, "-admin") {
		return false, errors.New("your Okta domain should not contain -admin. You can copy your domain from the Okta Developer Console. Follow these instructions to find it: https://developer.okta.com/docs/guides/find-your-domain/overview")
	}

	if thisObj.UserDefinedCredentials == nil {
		return false, errors.New("Invalid Credentials: APIKey is empty")
	}

	if msg := thisObj.UserDefinedCredentials.APIKey.ValidateAttributes(); msg != "" {
		return false, errors.New(msg)
	}

	// the API token must never be sent over plain HTTP
	if !strings.HasPrefix(thisObj.AppURL, "https://") {
		return false, errors.New("Invalid AppURL")
	}

	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(thisObj.AppURL, "/")+"/api/v1/users/me", nil)
	if err != nil {
		return false, errors.New("Invalid AppURL")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "SSWS "+thisObj.UserDefinedCredentials.APIKey.APIKey)

	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		if strings.Contains(err.Error(), "no such host") {
			return false, errors.New("Invalid AppURL")
		}
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return false, errors.New("Invalid URL/APIKey. Please check.")
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("Okta validation failed: %s", resp.Status)
	}

	return true, nil
}

func (apikey *APIKey) ValidateAttributes() string {
	var emptyAttributes []string
	errorResultStr := ""
	if apikey.APIKey == "" {
		emptyAttributes = append(emptyAttributes, "APIKey")
	}
	if len(emptyAttributes) > 0 {
		errorResultStr = fmt.Sprintf("Invalid Credentials: %s", strings.Join(emptyAttributes, ", ")+" is empty")
	}
	return errorResultStr
}

// INFO : You can implement your own implementation for the class
