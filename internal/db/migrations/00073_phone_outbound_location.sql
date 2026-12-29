-- 'phone_outbound' location type: the host calls the attendee. The booking form asks
-- the attendee for a required phone number, and the booking is stored exactly like the
-- allow_phone_call path (bookings.location_type = 'phone', location_value = 'tel:<number>'),
-- so tap-to-call, the calendar event location and the emails work unchanged. Only the
-- event type carries the new value; bookings.location_type has no CHECK.
--
-- Swap just the checked column as in 00071. Rebuilding the table from upstream's
-- column list would drop the Wisegrid settings already added by 90001 and 90006.
-- +goose Up
ALTER TABLE event_types ADD COLUMN location_type_new TEXT NOT NULL DEFAULT 'link'
    CHECK (location_type_new IN ('zoom','google_meet','teams','custom_video','phone','in_person','link','livekit','phone_outbound'));
UPDATE event_types SET location_type_new = location_type;
ALTER TABLE event_types DROP COLUMN location_type;
ALTER TABLE event_types RENAME COLUMN location_type_new TO location_type;

-- +goose Down
-- The widened CHECK stays (as in 00042 and 00071). An older binary does not know
-- 'phone_outbound', so those event types become 'phone' with no host number and are
-- deactivated: still a phone call, never silently a video meeting, and not bookable
-- until the operator enters a number (validateLocation requires one for 'phone').
-- Existing bookings are unaffected: they were stored as 'phone' + 'tel:<number>'.
UPDATE event_types SET location_type = 'phone', location_value = NULL, is_active = 0
WHERE location_type = 'phone_outbound';
