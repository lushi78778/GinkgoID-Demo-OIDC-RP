package controller

import (
	"errors"
	"net/http"
	"time"

	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/model"
	"github.com/lushi78778/GinkgoID-Demo-OIDC-RP/src/internal/service"
)

func (d *demo) sessionStatus(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_, err = d.CheckSession(r.Context(), cookie.Value, time.Now())
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, service.ErrDemoNeedsRenewal):
		w.WriteHeader(http.StatusConflict)
	case errors.Is(err, model.ErrDemoSessionInvalid):
		if err := d.removeSession(w, r, cookie.Value); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func (d *demo) removeSession(w http.ResponseWriter, r *http.Request, key string) error {
	if err := d.RemoveSession(r.Context(), key); err != nil {
		return err
	}
	setDemoCookie(w, sessionCookie, "", -1)
	return nil
}

func (d *demo) endRenewal(w http.ResponseWriter, r *http.Request, key string) {
	if err := d.removeSession(w, r, key); err != nil {
		d.databaseError(w, err)
		return
	}
	http.Redirect(w, r, "/?authorization_ended=1", http.StatusSeeOther)
}
